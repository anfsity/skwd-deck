use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use url::Url;

pub const API_HOST: &str = "https://app-api.pixiv.net";
pub const OAUTH_TOKEN_URL: &str = "https://oauth.secure.pixiv.net/auth/token";
pub const LOGIN_URL: &str = "https://app-api.pixiv.net/web/v1/login";
pub const REDIRECT_URI: &str = "https://app-api.pixiv.net/web/v1/users/auth/pixiv/callback";
pub const IMAGE_REFERER: &str = "https://app-api.pixiv.net/";

pub const CLIENT_ID: &str = "MOBrBDS8blbauoSck0ZfDbtuzpyT";
pub const CLIENT_SECRET: &str = "lsACyCD94FhDUtGTXi3QzcFE2uU1hqtDaKeqrdwj";
const HASH_SECRET: &str = "28c1fdd170a5204386cb1313c7077b34f83e4aaf4aa829ce78c231e05b0bae2c";

pub const APP_OS: &str = "android";
pub const APP_OS_VERSION: &str = "14";
pub const APP_VERSION: &str = "5.0.234";
pub const APP_USER_AGENT: &str = "PixivAndroidApp/5.0.234 (Android 14; Pixel 7)";

const PAGE_SIZE: u32 = 30;

pub fn is_image_host(host: &str) -> bool {
    host == "pximg.net" || host.ends_with(".pximg.net")
}

pub fn is_api_url(raw: &str) -> bool {
    let Some((scheme, host)) = crate::net::scheme_host(raw) else {
        return false;
    };
    scheme == "https" && host == "app-api.pixiv.net"
}

pub fn client_time_and_hash(now: SystemTime) -> (String, String) {
    let time = format_rfc3339_utc(now);
    let mut input = String::with_capacity(time.len() + HASH_SECRET.len());
    input.push_str(&time);
    input.push_str(HASH_SECRET);
    let hash = md5_hex(input.as_bytes());
    (time, hash)
}

pub fn encode_base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

pub fn pkce_challenge(verifier: &str) -> String {
    encode_base64url(&sha256(verifier.as_bytes()))
}

pub fn login_url(code_challenge: &str) -> String {
    let mut url = Url::parse(LOGIN_URL).expect("static Pixiv login URL");
    url.query_pairs_mut()
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("client", "pixiv-android");
    url.into()
}

pub fn extract_callback_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let valid_target = match parsed.scheme() {
        "pixiv" => parsed.host_str() == Some("account") && parsed.path() == "/login",
        "https" => {
            parsed.host_str() == Some("app-api.pixiv.net")
                && parsed.path() == "/web/v1/users/auth/pixiv/callback"
        }
        _ => false,
    };
    if !valid_target {
        return None;
    }
    parsed
        .query_pairs()
        .find_map(|(k, v)| (k == "code").then(|| v.trim().to_string()))
        .filter(|code| !code.is_empty())
}

pub fn token_exchange_form<'a>(code: &'a str, verifier: &'a str) -> [(&'static str, &'a str); 7] {
    [
        ("client_id", CLIENT_ID),
        ("client_secret", CLIENT_SECRET),
        ("code", code),
        ("code_verifier", verifier),
        ("redirect_uri", REDIRECT_URI),
        ("grant_type", "authorization_code"),
        ("include_policy", "true"),
    ]
}

pub fn token_refresh_form(refresh_token: &str) -> [(&'static str, &str); 6] {
    [
        ("client_id", CLIENT_ID),
        ("client_secret", CLIENT_SECRET),
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("get_secure_url", "true"),
        ("include_policy", "true"),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
    pub user_id: String,
}

#[derive(Default, Deserialize)]
struct RawAuthUser {
    #[serde(default)]
    id: Option<serde_json::Value>,
}

impl RawAuthUser {
    fn id_string(&self) -> String {
        match self.id.as_ref() {
            Some(serde_json::Value::String(s)) => s.trim().to_string(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    }
}

#[derive(Default, Deserialize)]
struct RawTokenBody {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    expires_in: u64,
    #[serde(default)]
    user: Option<RawAuthUser>,
    #[serde(default)]
    response: Option<RawTokenInner>,
    #[serde(default)]
    errors: Option<RawAuthErrors>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Default, Deserialize)]
struct RawTokenInner {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    expires_in: u64,
    #[serde(default)]
    user: Option<RawAuthUser>,
}

#[derive(Default, Deserialize)]
struct RawAuthErrors {
    #[serde(default)]
    system: Option<RawErrorMessage>,
}

#[derive(Default, Deserialize)]
struct RawErrorMessage {
    #[serde(default)]
    message: String,
    #[serde(default)]
    user_message: String,
}

pub fn parse_token_response(body: &str) -> Result<TokenPair, String> {
    let raw: RawTokenBody =
        serde_json::from_str(body).map_err(|err| format!("parse Pixiv auth response: {err}"))?;
    if let Some(msg) = raw
        .errors
        .and_then(|e| e.system)
        .map(|s| if s.user_message.is_empty() { s.message } else { s.user_message })
        .filter(|m| !m.is_empty())
    {
        return Err(format!("Pixiv auth error: {msg}"));
    }
    if let Some(err) = raw.error.filter(|e| !e.is_empty()) {
        return Err(format!("Pixiv auth error: {err}"));
    }
    let outer_user_id = raw.user.as_ref().map(RawAuthUser::id_string).unwrap_or_default();
    let (access_token, refresh_token, expires_in, user_id) = match raw.response {
        Some(inner) if !inner.access_token.is_empty() => {
            let inner_uid = inner.user.as_ref().map(RawAuthUser::id_string).unwrap_or_default();
            (
                inner.access_token,
                if inner.refresh_token.is_empty() {
                    raw.refresh_token
                } else {
                    inner.refresh_token
                },
                if inner.expires_in == 0 { raw.expires_in } else { inner.expires_in },
                if inner_uid.is_empty() { outer_user_id } else { inner_uid },
            )
        }
        _ => (raw.access_token, raw.refresh_token, raw.expires_in, outer_user_id),
    };
    if access_token.is_empty() {
        return Err(String::from("Pixiv auth response missing access_token"));
    }
    Ok(TokenPair { access_token, refresh_token, expires_in: expires_in.max(60), user_id })
}

#[derive(Debug, Clone, Copy)]
pub struct ListQuery<'a> {
    pub query: &'a str,
    pub page: u32,
    pub cursor: &'a str,
    pub mode: &'a str,
    pub sort: &'a str,
    pub orientation: &'a str,
    pub safety: &'a str,
    pub hide_ai: bool,
    pub user_id: &'a str,
    pub restrict: &'a str,
}

pub fn build_list_url(params: ListQuery<'_>) -> String {
    let cursor = params.cursor.trim();
    if params.page > 1 && !cursor.is_empty() && is_api_url(cursor) {
        return cursor.to_string();
    }
    let query = params.query.trim();
    let offset = params.page.saturating_sub(1).saturating_mul(PAGE_SIZE);
    let r18 = params.safety == "r18";

    if query.is_empty() {
        match params.mode {
            "follow" => {
                let mut url =
                    Url::parse(&format!("{API_HOST}/v2/illust/follow")).expect("static URL");
                url.query_pairs_mut().append_pair("restrict", "all");
                if offset > 0 {
                    url.query_pairs_mut().append_pair("offset", &offset.to_string());
                }
                url.into()
            }
            "bookmarks" => {
                let restrict = if params.restrict == "private" { "private" } else { "public" };
                let mut url = Url::parse(&format!("{API_HOST}/v1/user/bookmarks/illust"))
                    .expect("static URL");
                url.query_pairs_mut()
                    .append_pair("user_id", params.user_id.trim())
                    .append_pair("restrict", restrict)
                    .append_pair("filter", "for_android");
                url.into()
            }
            _ => {
                let mode = match (params.mode, r18) {
                    ("week" | "month", true) => "week_r18",
                    (_, true) => "day_r18",
                    ("week", false) => "week",
                    ("month", false) => "month",
                    (_, false) => "day",
                };
                let mut url =
                    Url::parse(&format!("{API_HOST}/v1/illust/ranking")).expect("static URL");
                url.query_pairs_mut()
                    .append_pair("mode", mode)
                    .append_pair("filter", "for_android");
                if offset > 0 {
                    url.query_pairs_mut().append_pair("offset", &offset.to_string());
                }
                url.into()
            }
        }
    } else {
        let sort = match params.sort {
            "date_asc" => "date_asc",
            "popular_desc" => "popular_desc",
            _ => "date_desc",
        };
        let mut url = Url::parse(&format!("{API_HOST}/v1/search/illust")).expect("static URL");
        url.query_pairs_mut()
            .append_pair("word", query)
            .append_pair("search_target", "partial_match_for_tags")
            .append_pair("sort", sort)
            .append_pair("filter", "for_android");
        if offset > 0 {
            url.query_pairs_mut().append_pair("offset", &offset.to_string());
        }
        url.into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PixivItem {
    pub id: String,
    pub full_url: String,
    pub thumb_url: String,
    pub resolution: String,
    pub title: String,
    pub purity: String,
    pub attribution: String,
    pub attribution_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PixivPage {
    pub results: Vec<PixivItem>,
    pub current_page: u32,
    pub last_page: u32,
    pub next_cursor: Option<String>,
}

#[derive(Default, Deserialize)]
struct ApiImageUrls {
    #[serde(default)]
    square_medium: String,
    #[serde(default)]
    medium: String,
    #[serde(default)]
    large: String,
    #[serde(default)]
    original: String,
}

#[derive(Default, Deserialize)]
struct ApiMetaSinglePage {
    #[serde(default)]
    original_image_url: String,
}

#[derive(Default, Deserialize)]
struct ApiMetaPage {
    #[serde(default)]
    image_urls: ApiImageUrls,
}

#[derive(Default, Deserialize)]
struct ApiUser {
    #[serde(default)]
    name: String,
}

#[derive(Default, Deserialize)]
struct ApiIllust {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    title: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    image_urls: ApiImageUrls,
    #[serde(default)]
    user: ApiUser,
    #[serde(default)]
    width: u32,
    #[serde(default)]
    height: u32,
    #[serde(default)]
    x_restrict: u8,
    #[serde(default)]
    illust_ai_type: u8,
    #[serde(default)]
    meta_single_page: ApiMetaSinglePage,
    #[serde(default)]
    meta_pages: Vec<ApiMetaPage>,
}

#[derive(Default, Deserialize)]
struct ApiIllustsResp {
    #[serde(default)]
    illusts: Vec<ApiIllust>,
    #[serde(default)]
    next_url: Option<String>,
    #[serde(default)]
    error: Option<RawErrorMessage>,
}

pub fn parse_illusts_json(
    body: &str,
    page: u32,
    orientation: &str,
    allow_r18: bool,
    hide_ai: bool,
) -> Result<PixivPage, String> {
    let resp: ApiIllustsResp =
        serde_json::from_str(body).map_err(|err| format!("parse Pixiv response: {err}"))?;
    if let Some(err) = resp.error {
        let msg = if err.user_message.is_empty() { err.message } else { err.user_message };
        if !msg.is_empty() {
            return Err(format!("Pixiv error: {msg}"));
        }
    }
    let page = page.max(1);
    let results = resp
        .illusts
        .into_iter()
        .filter(|illust| illust.id > 0 && illust.kind != "ugoira")
        .filter(|illust| allow_r18 || illust.x_restrict == 0)
        .filter(|illust| !hide_ai || illust.illust_ai_type != 2)
        .filter(|illust| matches_orientation(illust.width, illust.height, orientation))
        .filter_map(|illust| {
            let full_url = extract_original_url(&illust)?;
            let thumb_url = [
                illust.image_urls.large,
                illust.image_urls.medium,
                illust.image_urls.square_medium,
            ]
            .into_iter()
            .find(|url| !url.is_empty())
            .unwrap_or_else(|| full_url.clone());
            let id = illust.id.to_string();
            let attribution = if illust.user.name.is_empty() {
                String::new()
            } else {
                format!("Artwork by {} on Pixiv", illust.user.name)
            };
            let attribution_url = format!("https://www.pixiv.net/artworks/{id}");
            let purity = if illust.x_restrict > 0 { "nsfw" } else { "sfw" }.to_string();
            Some(PixivItem {
                id,
                full_url,
                thumb_url,
                resolution: format!("{}x{}", illust.width, illust.height),
                title: illust.title,
                purity,
                attribution,
                attribution_url,
            })
        })
        .collect();

    let next_cursor = resp.next_url.filter(|url| is_api_url(url));
    let last_page = if next_cursor.is_some() { page.saturating_add(1) } else { page };
    Ok(PixivPage { results, current_page: page, last_page, next_cursor })
}

fn extract_original_url(illust: &ApiIllust) -> Option<String> {
    if !illust.meta_single_page.original_image_url.is_empty() {
        return Some(illust.meta_single_page.original_image_url.clone());
    }
    if let Some(first) = illust.meta_pages.first() {
        for candidate in [
            &first.image_urls.original,
            &first.image_urls.large,
            &first.image_urls.medium,
        ] {
            if !candidate.is_empty() {
                return Some(candidate.clone());
            }
        }
    }
    for candidate in [&illust.image_urls.original, &illust.image_urls.large, &illust.image_urls.medium]
    {
        if !candidate.is_empty() {
            return Some(candidate.clone());
        }
    }
    None
}

fn matches_orientation(width: u32, height: u32, orientation: &str) -> bool {
    if width == 0 || height == 0 {
        return orientation.is_empty();
    }
    match orientation {
        "landscape" => width > height,
        "portrait" => height > width,
        "square" => width.abs_diff(height).saturating_mul(10) <= width.max(height),
        _ => true,
    }
}

fn format_rfc3339_utc(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
}

// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

// RFC 1321 MD5 (used solely for Pixiv's X-Client-Hash API header).
pub(crate) fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613,
        0xfd46_9501, 0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193,
        0xa679_438e, 0x49b4_0821, 0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d,
        0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8, 0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a, 0xfffa_3942, 0x8771_f681, 0x6d9d_6122,
        0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70, 0x289b_7ec6, 0xeaa1_27fa,
        0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665, 0xf429_2244,
        0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (slot, word) in m.iter_mut().zip(chunk.chunks_exact(4)) {
            *slot = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let next_d = d;
            d = c;
            c = b;
            b = b.wrapping_add(a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]).rotate_left(S[i]));
            a = next_d;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());

    let mut hex = String::with_capacity(32);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

// FIPS 180-4 SHA-256 (used for OAuth2 PKCE S256 challenge).
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
        0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
        0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
        0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
        0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
        0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
        0xc671_78f2,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (slot, word) in w.iter_mut().take(16).zip(chunk.chunks_exact(4)) {
            *slot = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_exact_mut(4).zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
#[path = "pixiv_tests.rs"]
mod tests;
