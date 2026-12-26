//! Regression tests for AR92_02 (Principal hardening & namespace isolation),
//! AR92_04 (Condition key whitelist/case-insensitivity & UTF-16 surrogate decoding),
//! and AR111_03 (strict UserIdArn/UserNameArn separation & empty Action/Resource rejection).

mod common;
#[path = "common/gw.rs"]
mod gw;

use anydb_mock_kv::MemKvStore;
use anydb_s3_gateway::{CAP_S3_READ, provision_s3_credential};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};

async fn mk_reader(
  plane: &TenantPlane<MemKvStore>,
  owner_sess: &AuthSession,
  name: &str,
  secret: &[u8],
) -> (u64, String, Vec<u8>) {
  let p = ok_or_fail(
    plane
      .create_principal(owner_sess, name, CapMask::from_raw(CAP_S3_READ))
      .await,
    "create reader principal",
  );
  let (ak, _) = ok_or_fail(
    provision_s3_credential(plane, owner_sess, p.principal_id, secret).await,
    "provision reader credential",
  );
  (p.principal_id, ak, secret.to_vec())
}

#[hio::test]
async fn ar92_02_and_ar111_03_reject_invalid_principals_and_empty_exclusions() {
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_, _, ak, sk) = setup_tenant_owner(&plane, "ar92-02a", "ar9202a", b"sec-ar92-02a").await;
  let creds = (ak.as_str(), sk.as_slice());
  let (addr, host, stop, srv) = start_gateway(kv, None).await;

  assert_eq!(
    send_signed(addr, &host, "PUT", "/pab-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let pab_block = b"<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/pab-bkt?publicAccessBlock",
      creds,
      &[],
      pab_block
    )
    .await
    .status,
    200
  );

  let bad_policies: [(&str, &[u8]); 20] = [
    (
      "wildcard-arn-root",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::*:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "wildcard-tenant-prefix",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"tenant-*"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "wildcard-star-question",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*?"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "wildcard-double-star",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"**"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "wildcard-user-arn",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::2:user/*"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "mixed-star-and-variant",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["*","tenant-*"]},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "not-principal-service",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotPrincipal":{"Service":"s3.amazonaws.com"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "not-principal-empty-obj",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotPrincipal":{},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "principal-empty-aws-arr",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":[]},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "deny-principal-service",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"Service":"ec2.amazonaws.com"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "principal-federated",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "principal-empty-str",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"","Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "not-principal-empty-str",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","NotPrincipal":{"AWS":""},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "principal-empty-arr",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":[],"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "principal-star-object-key",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"*":["arn:aws:iam::1:user/alice"]},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "principal-bare-anonymous",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"anonymous"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "action-empty-arr",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"2"},"Action":[],"Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "not-action-empty-arr",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"2"},"NotAction":[],"Resource":"arn:aws:s3:::pab-bkt/*"}]}"#,
    ),
    (
      "resource-empty-arr",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"2"},"Action":"s3:GetObject","Resource":[]}]}"#,
    ),
    (
      "not-resource-empty-arr",
      br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"2"},"Action":"s3:GetObject","NotResource":[]}]}"#,
    ),
  ];

  for (name, body) in bad_policies {
    let resp = send_signed(addr, &host, "PUT", "/pab-bkt?policy", creds, &[], body).await;
    assert_s3_err(&resp, 400, "MalformedPolicy", name);
  }

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn ar92_02_and_ar111_03_principal_namespace_isolation_and_restrict_public_buckets() {
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (tid, owner_sess, ak, sk) =
    setup_tenant_owner(&plane, "ar92-02b", "ar9202b", b"sec-ar92-02b").await;
  let creds = (ak.as_str(), sk.as_slice());
  let tid_num = tid.get();

  let mut same_id_reader: Option<(u64, String, Vec<u8>)> = None;
  for idx in 0..8 {
    let name = format!("r-{idx}");
    let reader = mk_reader(&plane, &owner_sess, &name, b"sec-reader").await;
    if reader.0 == tid_num {
      same_id_reader = Some(reader);
      break;
    }
  }
  let (same_pid, same_ak, same_sk) = match same_id_reader {
    Some(r) => r,
    None => mk_reader(&plane, &owner_sess, "r-primary", b"sec-reader").await,
  };
  let same_creds = (same_ak.as_str(), same_sk.as_slice());
  let (other_pid, other_ak, other_sk) =
    mk_reader(&plane, &owner_sess, "r-other", b"sec-other").await;
  let other_creds = (other_ak.as_str(), other_sk.as_slice());

  let same_pid_str = same_pid.to_string();
  let (_, named_ak, named_sk) = mk_reader(&plane, &owner_sess, &same_pid_str, b"sec-named").await;
  let named_creds = (named_ak.as_str(), named_sk.as_slice());
  let (addr, host, stop, srv) = start_gateway(kv, None).await;

  assert_eq!(
    send_signed(addr, &host, "PUT", "/iso-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "PUT", "/iso-bkt/obj.txt", creds, &[], b"data")
      .await
      .status,
    200
  );

  // 1. Canonical user-id ARN matches ONLY principal_id, never another principal named "<pid>".
  let user_arn_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{tid_num}:user/{same_pid}"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}}]}}"#
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/iso-bkt?policy",
      creds,
      &[],
      user_arn_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/iso-bkt/obj.txt", same_creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/iso-bkt/obj.txt",
      other_creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/iso-bkt/obj.txt",
      named_creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );

  // Leading-zero user/00<pid> must not match numeric principal_id == <pid>.
  let padded_arn_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{tid_num}:user/00{same_pid}"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}}]}}"#
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/iso-bkt?policy",
      creds,
      &[],
      padded_arn_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/iso-bkt/obj.txt", same_creds, &[], b"")
      .await
      .status,
    403
  );

  // Named user ARN matches only the named principal.
  let named_arn_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{tid_num}:user/r-other"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}}]}}"#
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/iso-bkt?policy",
      creds,
      &[],
      named_arn_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/iso-bkt/obj.txt",
      other_creds,
      &[],
      b""
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/iso-bkt/obj.txt", same_creds, &[], b"")
      .await
      .status,
    403
  );

  // 2. Bare numeric Principal {"AWS": "<other_pid>"} is scoped to account ID, not principal_id.
  let bare_pid_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{other_pid}"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}}]}}"#
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/iso-bkt?policy",
      creds,
      &[],
      bare_pid_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/iso-bkt/obj.txt",
      other_creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );

  // 3. Deny + NotPrincipal with bare account id != tid_num denies everyone in tid_num;
  //    with explicit user ARN it exempts only that user.
  let deny_not_acct_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}},{{"Effect":"Deny","NotPrincipal":{{"AWS":"{other_pid}"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}}]}}"#
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/iso-bkt?policy",
      creds,
      &[],
      deny_not_acct_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/iso-bkt/obj.txt",
      other_creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );

  let deny_not_user_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}},{{"Effect":"Deny","NotPrincipal":{{"AWS":"arn:aws:iam::{tid_num}:user/{other_pid}"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}}]}}"#
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/iso-bkt?policy",
      creds,
      &[],
      deny_not_user_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/iso-bkt/obj.txt",
      other_creds,
      &[],
      b""
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/iso-bkt/obj.txt", same_creds, &[], b"")
      .await
      .status,
    403
  );

  // 4. Valid Principal "*" and NotPrincipal Allow remain marked public and blocked by RestrictPublicBuckets.
  let pab_restrict = b"<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>";
  for pub_pol in [
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::999999:user/none"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::iso-bkt/*"}]}"#.as_slice(),
  ] {
    assert_eq!(
      send_signed(addr, &host, "DELETE", "/iso-bkt?publicAccessBlock", creds, &[], b"")
        .await
        .status,
      204
    );
    assert_eq!(
      send_signed(addr, &host, "PUT", "/iso-bkt?policy", creds, &[], pub_pol)
        .await
        .status,
      204
    );
    let st_open = send_signed(addr, &host, "GET", "/iso-bkt?policyStatus", creds, &[], b"").await;
    assert!(st_open.body_str().contains("<IsPublic>true</IsPublic>"));
    assert_eq!(
      send_signed(addr, &host, "GET", "/iso-bkt/obj.txt", other_creds, &[], b"")
        .await
        .status,
      200
    );

    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        "/iso-bkt?publicAccessBlock",
        creds,
        &[],
        pab_restrict
      )
      .await
      .status,
      200
    );
    let st_blocked =
      send_signed(addr, &host, "GET", "/iso-bkt?policyStatus", creds, &[], b"").await;
    assert!(st_blocked.body_str().contains("<IsPublic>false</IsPublic>"));
    assert_eq!(
      send_signed(addr, &host, "GET", "/iso-bkt/obj.txt", other_creds, &[], b"")
        .await
        .status,
      403
    );
  }

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn ar92_04_condition_whitelist_case_insensitive_and_utf16_surrogates() {
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (tid, owner_sess, ak, sk) =
    setup_tenant_owner(&plane, "ar92-04", "ar9204", b"sec-ar92-04").await;
  let creds = (ak.as_str(), sk.as_slice());
  let (reader_pid, r_ak, r_sk) = mk_reader(&plane, &owner_sess, "alice-u", b"sec-r04").await;
  let reader_creds = (r_ak.as_str(), r_sk.as_slice());
  let (addr, host, stop, srv) = start_gateway(kv, None).await;

  assert_eq!(
    send_signed(addr, &host, "PUT", "/cond-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cond-bkt/secret/%F0%9F%94%92.txt",
      creds,
      &[],
      b"locked"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cond-bkt/public/open.txt",
      creds,
      &[],
      b"open"
    )
    .await
    .status,
    200
  );

  // 1. Unsupported Condition keys must fail-closed at PUT ?policy with 400 MalformedPolicy.
  for bad_key_pol in [
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/*","Condition":{"StringEquals":{"aws:SourceVpc":"vpc-1"}}}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/*","Condition":{"StringEquals":{"aws:SourceIp":"10.0.0.1"}}}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/*","Condition":{"StringEquals":{"aws:PrincipalArn":"arn:aws:iam::1:root"}}}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/env":"prod"}}}]}"#.as_slice(),
  ] {
    let r = send_signed(addr, &host, "PUT", "/cond-bkt?policy", creds, &[], bad_key_pol).await;
    assert_s3_err(&r, 400, "MalformedPolicy", "unsupported condition key");
  }

  // 2. Mixed-case Condition keys normalize case-insensitively and enforce Deny accurately.
  let acct = tid.get();
  let case_pol = format!(
    r#"{{
      "Version":"2012-10-17",
      "Statement":[
        {{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::cond-bkt","arn:aws:s3:::cond-bkt/*"]}},
        {{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/public/*","Condition":{{"StringEquals":{{"AWS:PrincipalAccount":"{acct}","AWS:USERID":"{reader_pid}","Aws:UserName":"alice-u"}}}}}},
        {{"Effect":"Deny","Principal":"*","Action":"s3:ListBucket","Resource":"arn:aws:s3:::cond-bkt","Condition":{{"StringEquals":{{"S3:Prefix":"secret/"}}}}}}
      ]
    }}"#
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cond-bkt?policy",
      creds,
      &[],
      case_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  let denied_obj = send_signed(
    addr,
    &host,
    "GET",
    "/cond-bkt/public/open.txt",
    reader_creds,
    &[],
    b"",
  )
  .await;
  assert_s3_err(&denied_obj, 403, "AccessDenied", "mixed-case condition");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/cond-bkt/public/open.txt",
      creds,
      &[],
      b""
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/cond-bkt?list-type=2&prefix=secret%2F",
      reader_creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/cond-bkt?list-type=2&prefix=public%2F",
      reader_creds,
      &[],
      b""
    )
    .await
    .status,
    200
  );

  // 3. UTF-16 surrogate pairs decode to real UTF-8 scalars; lone surrogates return 400 MalformedPolicy.
  let surrogate_deny = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/secret/\uD83D\uDD12.txt"}]}"#;
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cond-bkt?policy",
      creds,
      &[],
      surrogate_deny
    )
    .await
    .status,
    204
  );
  let locked_resp = send_signed(
    addr,
    &host,
    "GET",
    "/cond-bkt/secret/%F0%9F%94%92.txt",
    creds,
    &[],
    b"",
  )
  .await;
  assert_s3_err(&locked_resp, 403, "AccessDenied", "utf16 surrogate deny");

  for bad_surrogate in [
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/secret/\uD800.txt"}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/secret/\uD800\u0041.txt"}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/secret/\uD800\uD800.txt"}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/secret/\uDC00.txt"}]}"#.as_slice(),
  ] {
    let r = send_signed(addr, &host, "PUT", "/cond-bkt?policy", creds, &[], bad_surrogate).await;
    assert_s3_err(&r, 400, "MalformedPolicy", "lone/invalid surrogate");
  }

  // 4. Single-char '?' wildcard matches 1 Unicode char (not 4 UTF-8 bytes).
  let q_one = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/secret/?.txt"}]}"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/cond-bkt?policy", creds, &[], q_one)
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/cond-bkt/secret/%F0%9F%94%92.txt",
      creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );
  let q_four = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cond-bkt/secret/????.txt"}]}"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/cond-bkt?policy", creds, &[], q_four)
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/cond-bkt/secret/%F0%9F%94%92.txt",
      creds,
      &[],
      b""
    )
    .await
    .status,
    200
  );

  stop.trigger();
  let _ = srv.await;
}
