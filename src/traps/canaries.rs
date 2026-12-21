pub const CANARY_PATHS: &[&str] = &[
    "/.env",
    "/.git/config",
    "/admin/export",
    "/api/v1/internal/audit",
    "/backup.sql",
    "/wp-login.php",
];

pub fn is_canary_path(pathname: &str) -> bool {
    let lower = pathname.to_ascii_lowercase();
    CANARY_PATHS.iter().any(|p| *p == lower)
}

pub fn robots_txt_with_decoys() -> String {
    [
        "User-agent: *",
        "Allow: /",
        "Disallow: /admin/export",
        "Disallow: /api/v1/internal/audit",
        "",
    ]
    .join("\n")
}