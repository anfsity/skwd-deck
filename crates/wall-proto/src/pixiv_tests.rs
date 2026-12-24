use std::time::{Duration, UNIX_EPOCH};

use super::*;

#[test]
fn md5_matches_rfc_1321_vectors() {
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(md5_hex(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
}

#[test]
fn pkce_challenge_matches_rfc_7636_appendix_b() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    assert_eq!(pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
}

#[test]
fn client_time_formats_utc_rfc3339() {
    // 2024-02-29T12:34:56Z (leap day)
    let stamp = UNIX_EPOCH + Duration::from_secs(1_709_210_096);
    let (time, hash) = client_time_and_hash(stamp);
    assert_eq!(time, "2024-02-29T12:34:56+00:00");
    assert_eq!(hash.len(), 32);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn extracts_pixiv_callback_codes() {
    assert_eq!(
        extract_callback_code("pixiv://account/login?code=abc123XYZ&via=login").as_deref(),
        Some("abc123XYZ")
    );
    assert_eq!(
        extract_callback_code("https://app-api.pixiv.net/web/v1/users/auth/pixiv/callback?code=ok")
            .as_deref(),
        Some("ok")
    );
    assert_eq!(extract_callback_code("https://evil.example/callback?code=nope"), None);
    assert_eq!(extract_callback_code("pixiv://other/path?code=nope"), None);
    assert_eq!(extract_callback_code("pixiv://account/login?via=login"), None);
}

#[test]
fn builds_ranking_and_search_urls() {
    let ranking = build_list_url(ListQuery {
        query: "",
        page: 1,
        cursor: "",
        mode: "week",
        sort: "date_desc",
        orientation: "",
        safety: "sfw",
        hide_ai: true,
        user_id: "",
        restrict: "public",
    });
    assert!(ranking.starts_with("https://app-api.pixiv.net/v1/illust/ranking?"));
    assert!(ranking.contains("mode=week"));

    let follow = build_list_url(ListQuery {
        query: "",
        page: 2,
        cursor: "",
        mode: "follow",
        sort: "date_desc",
        orientation: "",
        safety: "sfw",
        hide_ai: true,
        user_id: "",
        restrict: "public",
    });
    assert!(follow.starts_with("https://app-api.pixiv.net/v2/illust/follow?"));
    assert!(follow.contains("restrict=all"));
    assert!(follow.contains("offset=30"));

    let bookmarks = build_list_url(ListQuery {
        query: "",
        page: 1,
        cursor: "",
        mode: "bookmarks",
        sort: "date_desc",
        orientation: "",
        safety: "sfw",
        hide_ai: true,
        user_id: "987654",
        restrict: "private",
    });
    assert!(bookmarks.starts_with("https://app-api.pixiv.net/v1/user/bookmarks/illust?"));
    assert!(bookmarks.contains("user_id=987654"));
    assert!(bookmarks.contains("restrict=private"));

    let bookmark_cursor =
        "https://app-api.pixiv.net/v1/user/bookmarks/illust?user_id=987654&restrict=private&max_bookmark_id=12345";
    let bookmarks_next = build_list_url(ListQuery {
        query: "",
        page: 2,
        cursor: bookmark_cursor,
        mode: "bookmarks",
        sort: "date_desc",
        orientation: "",
        safety: "sfw",
        hide_ai: true,
        user_id: "987654",
        restrict: "private",
    });
    assert_eq!(bookmarks_next, bookmark_cursor);

    let search = build_list_url(ListQuery {
        query: "scenery",
        page: 2,
        cursor: "",
        mode: "day",
        sort: "popular_desc",
        orientation: "",
        safety: "sfw",
        hide_ai: true,
        user_id: "",
        restrict: "public",
    });
    assert!(search.starts_with("https://app-api.pixiv.net/v1/search/illust?"));
    assert!(search.contains("word=scenery"));
    assert!(search.contains("sort=popular_desc"));
    assert!(search.contains("offset=30"));

    let next_cursor = "https://app-api.pixiv.net/v1/search/illust?word=scenery&offset=60";
    let with_cursor = build_list_url(ListQuery {
        query: "scenery",
        page: 3,
        cursor: next_cursor,
        mode: "day",
        sort: "date_desc",
        orientation: "",
        safety: "sfw",
        hide_ai: true,
        user_id: "",
        restrict: "public",
    });
    assert_eq!(with_cursor, next_cursor);

    let bad_cursor = build_list_url(ListQuery {
        query: "scenery",
        page: 2,
        cursor: "https://evil.example/steal",
        mode: "day",
        sort: "date_desc",
        orientation: "",
        safety: "sfw",
        hide_ai: true,
        user_id: "",
        restrict: "public",
    });
    assert!(bad_cursor.starts_with("https://app-api.pixiv.net/v1/search/illust?"));
}

#[test]
fn parses_token_response_both_shapes() {
    let nested = r#"{"response":{"access_token":"acc1","refresh_token":"ref1","expires_in":3600,"user":{"id":"123456","name":"Alice"}}}"#;
    let parsed = parse_token_response(nested).expect("parse nested");
    assert_eq!(parsed.access_token, "acc1");
    assert_eq!(parsed.refresh_token, "ref1");
    assert_eq!(parsed.expires_in, 3600);
    assert_eq!(parsed.user_id, "123456");

    let flat = r#"{"access_token":"acc2","refresh_token":"ref2","expires_in":3600,"user":{"id":654321}}"#;
    let parsed2 = parse_token_response(flat).expect("parse flat");
    assert_eq!(parsed2.access_token, "acc2");
    assert_eq!(parsed2.refresh_token, "ref2");
    assert_eq!(parsed2.user_id, "654321");

    let err = r#"{"errors":{"system":{"message":"Invalid refresh token"}}}"#;
    assert!(parse_token_response(err).unwrap_err().contains("Invalid refresh token"));
}

#[test]
fn parses_and_filters_pixiv_illusts() {
    let raw = r#"{
        "illusts": [
            {
                "id": 1001,
                "title": "Mountain Dawn",
                "type": "illust",
                "width": 3840,
                "height": 2160,
                "x_restrict": 0,
                "illust_ai_type": 1,
                "user": { "name": "Hana" },
                "image_urls": { "medium": "https://i.pximg.net/c/540x540/img-master/1001_m.jpg", "large": "https://i.pximg.net/c/600x1200/img-master/1001_l.jpg" },
                "meta_single_page": { "original_image_url": "https://i.pximg.net/img-original/img/1001_p0.png" }
            },
            {
                "id": 1002,
                "title": "Animated",
                "type": "ugoira",
                "width": 1920,
                "height": 1080,
                "x_restrict": 0,
                "illust_ai_type": 1,
                "image_urls": { "large": "https://i.pximg.net/1002.jpg" },
                "meta_single_page": { "original_image_url": "https://i.pximg.net/1002.png" }
            },
            {
                "id": 1003,
                "title": "NSFW Art",
                "type": "illust",
                "width": 1920,
                "height": 1080,
                "x_restrict": 1,
                "illust_ai_type": 1,
                "image_urls": { "large": "https://i.pximg.net/1003.jpg" },
                "meta_single_page": { "original_image_url": "https://i.pximg.net/1003.png" }
            },
            {
                "id": 1004,
                "title": "AI Art",
                "type": "illust",
                "width": 1920,
                "height": 1080,
                "x_restrict": 0,
                "illust_ai_type": 2,
                "image_urls": { "large": "https://i.pximg.net/1004.jpg" },
                "meta_single_page": { "original_image_url": "https://i.pximg.net/1004.png" }
            },
            {
                "id": 1005,
                "title": "Multi Page Portrait",
                "type": "illust",
                "width": 1080,
                "height": 1920,
                "x_restrict": 0,
                "illust_ai_type": 0,
                "user": { "name": "Ken" },
                "image_urls": { "large": "https://i.pximg.net/1005_l.jpg" },
                "meta_pages": [
                    { "image_urls": { "original": "https://i.pximg.net/1005_p0.jpg" } }
                ]
            }
        ],
        "next_url": "https://app-api.pixiv.net/v1/illust/ranking?mode=day&offset=30"
    }"#;

    let safe_landscape = parse_illusts_json(raw, 1, "landscape", false, true).expect("parse");
    assert_eq!(safe_landscape.results.len(), 1);
    assert_eq!(safe_landscape.results[0].id, "1001");
    assert_eq!(safe_landscape.results[0].full_url, "https://i.pximg.net/img-original/img/1001_p0.png");
    assert_eq!(safe_landscape.results[0].attribution, "Artwork by Hana on Pixiv");
    assert_eq!(safe_landscape.results[0].attribution_url, "https://www.pixiv.net/artworks/1001");
    assert_eq!(safe_landscape.last_page, 2);
    assert!(safe_landscape.next_cursor.is_some());

    let all_allowed = parse_illusts_json(raw, 1, "", true, false).expect("parse all");
    assert_eq!(all_allowed.results.len(), 4);
    assert_eq!(all_allowed.results[3].full_url, "https://i.pximg.net/1005_p0.jpg");
}

#[test]
fn image_host_allowlist() {
    assert!(is_image_host("i.pximg.net"));
    assert!(is_image_host("pximg.net"));
    assert!(!is_image_host("i.pximg.net.evil.com"));
    assert!(!is_image_host("evil.com"));
}
