//! Streaming AWS S3 browser `POST Policy` multipart form handler (`POST /{bucket}`).

use core::{fmt::Write as _, str::from_utf8};

use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask, TenantAuthSpi, TriggerCtx};
use anydb_spi_type::{EngineId, PrincipalId, TenantId};
use aws_sigv4::{parse_amz_date, verify_post_policy};
use hio::srv::{Ctx, Response, StatusCode};
use mime_stream::{
  FormEvent, FormFileMeta, MultipartFormCfg, MultipartFormParser, parse_multipart_form_boundary,
};

use crate::{
  auth::{CAP_S3_WRITE, now_ms, now_secs, parse_s3_route, resolve_s3_credential, uri_encode},
  bucket_cfg::{BucketEncryptionConfig, ObjectLockConfig},
  bucket_cors::CorsRespHint,
  checksum::{base64_decode, parse_http_or_iso_secs},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{RETENTION_COMPLIANCE, RETENTION_GOVERNANCE, RETENTION_NONE, S3Store, SseAlg},
  object::{check_write_preconditions, validate_object_key},
  object_version::{ExtractedHeaders, PutWriteSpec, apply_put_write_headers},
  post_policy::{MAX_POST_POLICY_BYTES, evaluate_post_policy, parse_post_policy},
  sigv4::map_sigv4_err,
  sigv4_chunked::{MultipartFileReader, RawBodySrc, ReqPayloadStream},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_config::parse_tagging_header,
};

const MAX_USER_META_BYTES: usize = 2048;

pub(crate) fn parse_single_multipart_content_type<G>(ctx: &Ctx<G>) -> S3Result<Option<String>> {
  let mut matched: Option<&str> = None;
  let mut count = 0usize;
  for (name, val) in ctx.head().field_li() {
    if name.eq_ignore_ascii_case("content-type") {
      count += 1;
      matched = Some(val);
    }
  }
  let Some(ct) = matched else {
    return Ok(None);
  };
  let media = ct.split(';').next().unwrap_or("").trim();
  if !media.eq_ignore_ascii_case("multipart/form-data") {
    return Ok(None);
  }
  if count > 1 {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "multiple Content-Type headers are not allowed",
    ));
  }
  let _ = parse_multipart_form_boundary(ct)
    .map_err(|err| S3Error::new(S3ErrCode::InvalidArgument, err.to_string()))?;
  Ok(Some(ct.to_owned()))
}

struct ParsedFormHead {
  fields: Vec<(String, String)>,
  file_meta: FormFileMeta,
  parser: MultipartFormParser,
  raw: RawBodySrc,
  cur_buf: Vec<u8>,
  pos: usize,
}

async fn read_post_form_head<G>(ctx: &Ctx<G>, content_type: &str) -> S3Result<ParsedFormHead> {
  let mut parser =
    MultipartFormParser::from_content_type(content_type, MultipartFormCfg::default())
      .map_err(|err| S3Error::new(S3ErrCode::InvalidArgument, err.to_string()))?;
  let mut raw = RawBodySrc::from_ctx(ctx);
  let mut cur_buf = Vec::new();
  let mut pos = 0usize;
  let mut fields: Vec<(String, String)> = Vec::new();

  loop {
    if pos < cur_buf.len() {
      let ev = parser
        .next_event(&cur_buf, &mut pos)
        .map_err(|err| S3Error::new(S3ErrCode::InvalidArgument, err.to_string()))?;
      match ev {
        FormEvent::TextField { name, value } => {
          let lower = name.to_ascii_lowercase();
          if lower == "file" {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "file form field must carry a filename parameter",
            ));
          }
          if fields.iter().any(|(k, _)| k == &lower) {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              format!("duplicate multipart form field: {lower}"),
            ));
          }
          let text = from_utf8(&value)
            .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "form field must be UTF-8"))?
            .to_owned();
          fields.push((lower, text));
          continue;
        }
        FormEvent::FileStart(file_meta) => {
          if !file_meta.name.eq_ignore_ascii_case("file") {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "multipart file field must be named 'file'",
            ));
          }
          return Ok(ParsedFormHead {
            fields,
            file_meta,
            parser,
            raw,
            cur_buf,
            pos,
          });
        }
        FormEvent::Finished => {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "missing file field in multipart POST form",
          ));
        }
        FormEvent::FileData(_) | FormEvent::FileEnd => {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "unexpected file event before FileStart",
          ));
        }
        FormEvent::NeedMore => {}
      }
    }

    match raw.pull_chunk().await? {
      Some(next) => {
        cur_buf = next;
        pos = 0;
      }
      None => loop {
        let ev = parser
          .finish_events()
          .map_err(|err| S3Error::new(S3ErrCode::InvalidArgument, err.to_string()))?;
        match ev {
          FormEvent::TextField { .. } => {}
          FormEvent::Finished => {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "missing file field in multipart POST form",
            ));
          }
          _ => {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "truncated multipart POST form before file part",
            ));
          }
        }
      },
    }
  }
}

fn form_field<'a>(fields: &'a [(String, String)], lower_name: &str) -> Option<&'a str> {
  fields
    .iter()
    .find(|(k, _)| k == lower_name)
    .map(|(_, v)| v.as_str())
}

fn parse_credential_field(raw: &str) -> S3Result<(&str, &str, &str)> {
  let parts: Vec<&str> = raw.split('/').collect();
  if parts.len() != 5 || parts[3] != "s3" || parts[4] != "aws4_request" {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "malformed X-Amz-Credential in POST form",
    ));
  }
  let (ak, date, region) = (parts[0], parts[1], parts[2]);
  if ak.is_empty()
    || region.is_empty()
    || date.len() != 8
    || !date.bytes().all(|b| b.is_ascii_digit())
  {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "invalid X-Amz-Credential scope in POST form",
    ));
  }
  Ok((ak, date, region))
}

fn extract_post_headers(
  fields: &[(String, String)],
  file_content_type: Option<&str>,
  lock_cfg: Option<&ObjectLockConfig>,
  enc_cfg: Option<&BucketEncryptionConfig>,
  now: u64,
) -> S3Result<ExtractedHeaders> {
  let content_type = form_field(fields, "content-type")
    .or(file_content_type)
    .filter(|s| !s.is_empty())
    .unwrap_or("application/octet-stream")
    .to_owned();

  let mut user_meta = Vec::new();
  let mut meta_bytes = 0usize;
  for (name, val) in fields {
    if let Some(suffix) = name.strip_prefix("x-amz-meta-")
      && !suffix.is_empty()
    {
      meta_bytes = meta_bytes.saturating_add(suffix.len() + val.len());
      if meta_bytes > MAX_USER_META_BYTES {
        return Err(S3Error::new(
          S3ErrCode::MetadataTooLarge,
          "user metadata exceeds 2 KiB limit",
        ));
      }
      user_meta.push((suffix.to_owned(), val.clone()));
    }
  }

  let tags = match form_field(fields, "x-amz-tagging") {
    Some(raw) => parse_tagging_header(raw)?,
    None => Vec::new(),
  };

  if form_field(fields, "x-amz-server-side-encryption-customer-algorithm").is_some()
    || form_field(fields, "x-amz-server-side-encryption-customer-key").is_some()
  {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "SSE-C headers are not supported on browser POST form uploads",
    ));
  }

  let req_sse = form_field(fields, "x-amz-server-side-encryption");
  let req_kms_key = form_field(fields, "x-amz-server-side-encryption-aws-kms-key-id");
  let (sse_alg, sse_kms_key_id) = if let Some(alg_raw) = req_sse {
    let Some(alg) = SseAlg::parse(alg_raw).filter(|a| !a.is_none()) else {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "unsupported x-amz-server-side-encryption",
      ));
    };
    if alg == SseAlg::Aes256 && req_kms_key.is_some() {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "KMS key id is invalid with AES256",
      ));
    }
    (alg, req_kms_key.unwrap_or("").to_owned())
  } else if req_kms_key.is_some() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "KMS key id requires x-amz-server-side-encryption: aws:kms",
    ));
  } else if let Some(def) = enc_cfg {
    (def.sse_algorithm, def.kms_key_id.clone())
  } else {
    (SseAlg::None, String::new())
  };

  let hdr_mode = form_field(fields, "x-amz-object-lock-mode");
  let hdr_until = form_field(fields, "x-amz-object-lock-retain-until-date");
  let hdr_lh = form_field(fields, "x-amz-object-lock-legal-hold");
  let lock_enabled = lock_cfg.is_some_and(|c| c.enabled);
  if (hdr_mode.is_some() || hdr_until.is_some() || hdr_lh.is_some()) && !lock_enabled {
    return Err(S3Error::new(
      S3ErrCode::InvalidRequest,
      "Bucket is missing Object Lock configuration",
    ));
  }
  let (retention_mode, retain_until_ms) = match (hdr_mode, hdr_until) {
    (Some(m), Some(dt)) => {
      let mode = match m {
        "GOVERNANCE" => RETENTION_GOVERNANCE,
        "COMPLIANCE" => RETENTION_COMPLIANCE,
        _ => {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "invalid x-amz-object-lock-mode",
          ));
        }
      };
      let secs = parse_http_or_iso_secs(dt)
        .filter(|&s| s > 0)
        .ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InvalidArgument,
            "invalid x-amz-object-lock-retain-until-date",
          )
        })?;
      let ms = (secs as u64) * 1_000;
      if ms <= now {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "retain-until date must be in the future",
        ));
      }
      (mode, ms)
    }
    (None, None) => {
      if let Some(cfg) = lock_cfg.filter(|c| c.enabled && c.default_mode != RETENTION_NONE) {
        let days = cfg
          .default_days
          .map(u64::from)
          .or_else(|| cfg.default_years.map(|y| u64::from(y) * 365))
          .unwrap_or(0);
        (
          cfg.default_mode,
          now.saturating_add(days.saturating_mul(86_400_000)),
        )
      } else {
        (RETENTION_NONE, 0)
      }
    }
    _ => {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "both x-amz-object-lock-mode and retain-until-date are required",
      ));
    }
  };
  let legal_hold = match hdr_lh {
    Some("ON") => true,
    Some("OFF") | None => false,
    Some(_) => {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "invalid x-amz-object-lock-legal-hold",
      ));
    }
  };

  Ok(ExtractedHeaders {
    content_type,
    user_meta,
    cache_control: form_field(fields, "cache-control").unwrap_or("").to_owned(),
    content_disposition: form_field(fields, "content-disposition")
      .unwrap_or("")
      .to_owned(),
    content_encoding: form_field(fields, "content-encoding")
      .unwrap_or("")
      .to_owned(),
    content_language: form_field(fields, "content-language")
      .unwrap_or("")
      .to_owned(),
    expires: form_field(fields, "expires").unwrap_or("").to_owned(),
    tags,
    sse_alg,
    sse_kms_key_id,
    sse_c: None,
    retention_mode,
    retain_until_ms,
    legal_hold,
  })
}

fn push_xml_escaped(out: &mut String, raw: &str) {
  for ch in raw.chars() {
    match ch {
      '&' => out.push_str("&amp;"),
      '<' => out.push_str("&lt;"),
      '>' => out.push_str("&gt;"),
      '"' => out.push_str("&quot;"),
      '\'' => out.push_str("&apos;"),
      c => out.push(c),
    }
  }
}

fn build_post_location<G>(
  ctx: &Ctx<G>,
  bucket: &str,
  key: &str,
  base_domain: Option<&str>,
) -> String {
  let is_vhost = parse_s3_route(ctx.header("host"), "/", base_domain)
    .ok()
    .is_some_and(|r| r.target.bucket.is_some());
  let enc_key = uri_encode(key, false);
  let path = if is_vhost {
    format!("/{enc_key}")
  } else {
    format!("/{}/{enc_key}", uri_encode(bucket, false))
  };
  let scheme = if ctx
    .header("x-forwarded-proto")
    .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
  {
    "https"
  } else {
    "http"
  };
  match ctx.header("host").map(str::trim).filter(|h| !h.is_empty()) {
    Some(host) => format!("{scheme}://{host}{path}"),
    None => path,
  }
}

fn render_post_response_xml(location: &str, bucket: &str, key: &str, etag: &str) -> Vec<u8> {
  let mut xml = String::with_capacity(192 + location.len() + bucket.len() + key.len());
  xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<PostResponse><Location>");
  push_xml_escaped(&mut xml, location);
  xml.push_str("</Location><Bucket>");
  push_xml_escaped(&mut xml, bucket);
  xml.push_str("</Bucket><Key>");
  push_xml_escaped(&mut xml, key);
  xml.push_str("</Key><ETag>");
  let _ = write!(xml, "&quot;{etag}&quot;");
  xml.push_str("</ETag></PostResponse>");
  xml.into_bytes()
}

pub(crate) struct PostObjectReq<'a> {
  pub content_type: &'a str,
  pub bucket: &'a str,
  pub explicit_tid: Option<TenantId>,
  pub base_domain: Option<&'a str>,
  pub max_skew_secs: Option<u64>,
  pub trace_id: u64,
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// Streaming `POST /{bucket}` browser `POST Policy` multipart form handler.
  pub(crate) async fn post_object_form<G>(
    &self,
    ctx: &Ctx<G>,
    req: PostObjectReq<'_>,
    cors_hint: &mut CorsRespHint,
  ) -> S3Result<Response> {
    let head = read_post_form_head(ctx, req.content_type).await?;
    let fields = &head.fields;

    let alg = form_field(fields, "x-amz-algorithm").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AccessDenied,
        "missing X-Amz-Algorithm in POST form",
      )
    })?;
    if alg != "AWS4-HMAC-SHA256" {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "unsupported X-Amz-Algorithm in POST form",
      ));
    }

    let cred = form_field(fields, "x-amz-credential").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AccessDenied,
        "missing X-Amz-Credential in POST form",
      )
    })?;
    let (access_key, cred_date, region) = parse_credential_field(cred)?;

    let amz_date = form_field(fields, "x-amz-date")
      .ok_or_else(|| S3Error::new(S3ErrCode::AccessDenied, "missing X-Amz-Date in POST form"))?;
    let req_ts = parse_amz_date(amz_date).map_err(map_sigv4_err)?;
    if !amz_date.starts_with(cred_date) {
      return Err(S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "X-Amz-Date does not match X-Amz-Credential date",
      ));
    }
    let now_sec = now_secs();
    if let Some(max_skew) = req.max_skew_secs
      && now_sec.abs_diff(req_ts) > max_skew
    {
      return Err(S3Error::new(
        S3ErrCode::RequestTimeTooSkewed,
        "POST form X-Amz-Date timestamp is outside allowed skew window",
      ));
    }

    if form_field(fields, "x-amz-security-token").is_some() {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "invalid or unissued temporary security token",
      ));
    }

    let policy_b64 = form_field(fields, "policy")
      .ok_or_else(|| S3Error::new(S3ErrCode::AccessDenied, "missing Policy in POST form"))?;
    if policy_b64.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "empty Policy in POST form",
      ));
    }
    let sig = form_field(fields, "x-amz-signature").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AccessDenied,
        "missing X-Amz-Signature in POST form",
      )
    })?;

    let (tenant_id, principal, secret) = resolve_s3_credential(self.plane(), access_key).await?;
    verify_post_policy(&secret, cred_date, region, "s3", policy_b64, sig).map_err(map_sigv4_err)?;

    if let Some(tid) = req.explicit_tid
      && tid != tenant_id
    {
      *cors_hint = CorsRespHint::Suppress;
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "virtual host tenant does not match credentials",
      ));
    }

    let Some(principal_id) = PrincipalId::new(principal.principal_id) else {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "zero principal id is invalid",
      ));
    };
    let gate = TenantAuthSpi::check_gate(self.plane(), tenant_id);
    if gate.suspended || !gate.engine_mask.contains(EngineId::S3) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "S3 engine disabled or tenant suspended",
      ));
    }
    let session = AuthSession {
      tenant_id,
      principal_id,
      engine_id: EngineId::S3,
      cap_mask: CapMask::from_raw(principal.cap_mask),
      trigger_ctx: TriggerCtx::new(req.trace_id),
      is_system: false,
    };
    *cors_hint = CorsRespHint::Resolved(tenant_id, req.bucket.to_owned());

    let policy_raw = base64_decode(policy_b64)
      .filter(|raw| raw.len() <= MAX_POST_POLICY_BYTES)
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "invalid Base64 POST policy"))?;
    let policy_str = from_utf8(&policy_raw)
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "POST policy must be UTF-8 JSON"))?;
    let policy_doc = parse_post_policy(policy_str)?;

    let raw_key = form_field(fields, "key")
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "missing key in POST form"))?;
    let file_name = head.file_meta.file_name.as_str();
    let final_key = if raw_key.contains("${filename}") {
      raw_key.replace("${filename}", file_name)
    } else {
      raw_key.to_owned()
    };
    validate_object_key(&final_key)?;

    let len_range = evaluate_post_policy(
      req.bucket,
      &final_key,
      fields,
      head.file_meta.content_type.as_deref(),
      &policy_doc,
      now_sec,
    )?;

    let redirect_url = form_field(fields, "success_action_redirect")
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(str::to_owned);
    if let Some(url) = &redirect_url {
      let lower = url.to_ascii_lowercase();
      if (!lower.starts_with("http://") && !lower.starts_with("https://"))
        || url.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
      {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "invalid success_action_redirect URL",
        ));
      }
    }
    let success_status = form_field(fields, "success_action_status")
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(str::to_owned);
    if let Some(st) = &success_status
      && !matches!(st.as_str(), "200" | "201" | "204")
    {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "success_action_status must be 200, 201, or 204",
      ));
    }

    let res = self
      .authorize_object(
        &session,
        req.bucket,
        &final_key,
        "s3:PutObject",
        CapMask::from_raw(CAP_S3_WRITE),
      )
      .await?;
    let bucket_id = res.resource_id;

    let if_match = form_field(fields, "if-match").or_else(|| ctx.header("if-match"));
    let if_none_match = form_field(fields, "if-none-match").or_else(|| ctx.header("if-none-match"));
    let existing = if if_match.is_some() || if_none_match.is_some() {
      let loaded = self.load_current_object(bucket_id, &final_key).await?;
      check_write_preconditions(loaded.as_ref(), if_match, if_none_match)?;
      Some(loaded)
    } else {
      None
    };

    let (versioning, lock_cfg, enc_cfg) = self.load_bucket_write_cfgs(bucket_id).await?;
    let now = now_ms();
    let hdrs = extract_post_headers(
      fields,
      head.file_meta.content_type.as_deref(),
      lock_cfg.as_ref(),
      enc_cfg.as_ref(),
      now,
    )?;

    let payload = ReqPayloadStream::from_multipart_file(MultipartFileReader {
      parser: head.parser,
      raw: head.raw,
      cur_buf: head.cur_buf,
      pos: head.pos,
      file_bytes: 0,
      len_range,
      seen_file_end: false,
      eof_reached: false,
    });

    let out = self
      .execute_put_write(
        ctx,
        &session,
        PutWriteSpec {
          res: &res,
          bucket: req.bucket,
          key: &final_key,
          versioning,
          hdrs,
          existing,
          if_match,
          if_none_match,
          now,
        },
        payload,
      )
      .await?;

    let location = build_post_location(ctx, req.bucket, &final_key, req.base_domain);
    let resp = if let Some(url) = redirect_url {
      let sep = if url.contains('?') { '&' } else { '?' };
      let quoted_etag = format!("\"{}\"", out.etag_str);
      let dest = format!(
        "{url}{sep}bucket={}&key={}&etag={}",
        uri_encode(req.bucket, true),
        uri_encode(&final_key, true),
        uri_encode(&quoted_etag, true)
      );
      Response::new(StatusCode::from_u16(303))
        .header("location", dest)
        .header("etag", quoted_etag)
    } else {
      match success_status.as_deref() {
        Some("200") => Response::new(StatusCode::OK)
          .header("location", location)
          .header("etag", format!("\"{}\"", out.etag_str)),
        Some("201") => {
          let xml = render_post_response_xml(&location, req.bucket, &final_key, &out.etag_str);
          Response::new(StatusCode::CREATED)
            .header("content-type", "application/xml")
            .header("location", location)
            .header("etag", format!("\"{}\"", out.etag_str))
            .body(xml)
        }
        _ => Response::new(StatusCode::NO_CONTENT)
          .header("location", location)
          .header("etag", format!("\"{}\"", out.etag_str)),
      }
    };

    Ok(apply_put_write_headers(resp, &out))
  }
}
