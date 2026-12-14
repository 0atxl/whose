//! Only these fixed asset names are web routes. No request or process data is
//! used to construct a filesystem path. Resolve installed artwork once at startup.
use axum::body::Bytes;
use axum::http::header;
use axum::routing::get;
use axum::Router;

macro_rules! svgs {
    ($($name:literal),+ $(,)?) => {
        &[$(($name, include_bytes!(concat!("icons/", $name, ".svg")) as &[u8])),+]
    };
}

const SVG: &[(&str, &[u8])] = svgs![
    "aider",
    "antigravity",
    "astro",
    "brave",
    "bun",
    "chrome",
    "claude",
    "clickhouse",
    "codex",
    "cursor",
    "deno",
    "discord",
    "docker",
    "electron",
    "fastapi",
    "firefox",
    "gemini",
    "go",
    "kubernetes",
    "mariadb",
    "memcached",
    "mongodb",
    "mysql",
    "nats",
    "next",
    "nginx",
    "node",
    "npm",
    "obsidian",
    "opencode",
    "pnpm",
    "podman",
    "postgres",
    "python",
    "rabbitmq",
    "redis",
    "rust",
    "slack",
    "telegram",
    "valkey",
    "vite",
    "vscode",
    "windsurf",
    "yarn",
    "zed",
];
const CHROMIUM: &[u8] = include_bytes!("icons/chromium.png");

pub(super) fn register(mut router: Router) -> Router {
    #[cfg(target_os = "linux")]
    let desktop = linux::Desktop::discover();

    for &(key, embedded) in SVG.iter().chain([("chromium", CHROMIUM)].iter()) {
        let image = Bytes::from_static(embedded);
        #[cfg(target_os = "linux")]
        let image = desktop.lookup(key).map(Bytes::from).unwrap_or(image);
        let mime = if image.starts_with(b"\x89PNG") {
            "image/png"
        } else {
            "image/svg+xml"
        };
        router = router.route(
            &format!("/icons/{key}"),
            get(move || async move {
                (
                    [
                        (header::CONTENT_TYPE, mime),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                        (header::CACHE_CONTROL, "private, max-age=3600"),
                        (
                            header::CONTENT_SECURITY_POLICY,
                            "default-src 'none'; style-src 'unsafe-inline'; sandbox",
                        ),
                        (
                            header::HeaderName::from_static("cross-origin-resource-policy"),
                            "same-origin",
                        ),
                    ],
                    image,
                )
            }),
        );
    }
    router.route(
        "/icons/NOTICE.txt",
        get(|| async { include_str!("icons/NOTICE.txt") }),
    )
}

#[cfg(target_os = "linux")]
mod linux {
    use std::env;
    use std::fs::{self, File};
    use std::io::Read;
    use std::path::{Path, PathBuf};

    pub(super) struct Desktop {
        roots: Vec<PathBuf>,
        theme: Option<String>,
    }

    fn desktop_ids(key: &str) -> &'static [&'static str] {
        match key {
            "chromium" => &["chromium", "chromium-browser", "org.chromium.Chromium"],
            "chrome" => &["google-chrome", "com.google.Chrome"],
            "brave" => &["brave-browser", "com.brave.Browser"],
            "firefox" => &["firefox", "org.mozilla.firefox"],
            "vscode" => &["code", "com.microsoft.VSCode", "visual-studio-code"],
            "cursor" => &["cursor", "co.anysphere.cursor"],
            "windsurf" => &["windsurf"],
            "opencode" => &["ai.opencode.desktop", "opencode"],
            "antigravity" => &["antigravity"],
            "discord" => &["discord", "com.discordapp.Discord"],
            "slack" => &["slack", "com.slack.Slack"],
            "telegram" => &["org.telegram.desktop", "telegramdesktop"],
            "obsidian" => &["obsidian", "md.obsidian.Obsidian"],
            "zed" => &["dev.zed.Zed", "zed"],
            _ => &[],
        }
    }

    fn absolute(var: &str) -> Option<PathBuf> {
        env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    }

    fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && !name.starts_with('.')
            && name.len() <= 128
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-_+".contains(&c))
    }

    // Only read small regular files. Never launch an app, resolve Exec=, or
    // treat an absolute path from a desktop entry as a file to serve.
    fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > limit {
            return None;
        }
        let mut bytes = Vec::new();
        File::open(path)
            .ok()?
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        (bytes.len() as u64 <= limit).then_some(bytes)
    }

    fn setting(path: &Path, group: &str, key: &str) -> Option<String> {
        let data = read(path, 128 * 1024)?;
        let mut active = false;
        for line in std::str::from_utf8(&data).ok()?.lines().map(str::trim) {
            if line.starts_with('[') {
                active = line == group;
            } else if active {
                if let Some((k, value)) = line.split_once('=') {
                    if k.trim() == key && valid_name(value.trim()) {
                        return Some(value.trim().into());
                    }
                }
            }
        }
        None
    }

    // Local SVGs can contain active content. Only use raster images under an
    // icon root, with bounded dimensions and file size. The compiled SVGs are
    // the fallback for vector-only themes and unsupported desktop entries.
    fn png(root: &Path, relative: &Path) -> Option<Vec<u8>> {
        let path = root.join(relative).canonicalize().ok()?;
        if !path.starts_with(root) || path.extension()? != "png" {
            return None;
        }
        let data = read(&path, 512 * 1024)?;
        if !data.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
            || !data.ends_with(b"\0\0\0\0IEND\xae\x42\x60\x82")
        {
            return None;
        }
        for &dim in data.get(16..24)?.as_chunks::<4>().0 {
            if !(1..=1024).contains(&u32::from_be_bytes(dim)) {
                return None;
            }
        }
        Some(data)
    }

    impl Desktop {
        pub(super) fn discover() -> Self {
            let home = absolute("HOME");
            let config =
                absolute("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
            let theme = config.and_then(|config| {
                ["gtk-4.0/settings.ini", "gtk-3.0/settings.ini"]
                    .iter()
                    .find_map(|file| {
                        setting(&config.join(file), "[Settings]", "gtk-icon-theme-name")
                            .filter(|s| s != "hicolor")
                    })
            });
            let user = absolute("XDG_DATA_HOME").or_else(|| home.map(|h| h.join(".local/share")));
            let dirs = env::var_os("XDG_DATA_DIRS")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
            let roots = user
                .into_iter()
                .chain(env::split_paths(&dirs).filter(|p| p.is_absolute()))
                .collect();
            Self { roots, theme }
        }

        pub(super) fn lookup(&self, key: &str) -> Option<Vec<u8>> {
            let ids = desktop_ids(key);
            let name = self.roots.iter().find_map(|root| {
                ids.iter().find_map(|id| {
                    setting(
                        &root.join(format!("applications/{id}.desktop")),
                        "[Desktop Entry]",
                        "Icon",
                    )
                })
            })?;
            let filename = format!("{}.png", name.strip_suffix(".png").unwrap_or(&name));
            for theme in self.theme.as_deref().into_iter().chain(["hicolor"]) {
                for root in &self.roots {
                    let dir = root.join("icons").join(theme);
                    if !dir.is_dir() {
                        continue;
                    }
                    for size in [48, 64, 32, 96, 128, 24, 256, 512, 16] {
                        let path = format!("{size}x{size}/apps/{filename}");
                        if let Some(icon) = png(&dir, Path::new(&path)) {
                            return Some(icon);
                        }
                    }
                }
            }
            self.roots
                .iter()
                .find_map(|root| png(&root.join("pixmaps"), Path::new(&filename)))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::web::icons::CHROMIUM;
        use std::os::unix::fs::symlink;
        use std::time::SystemTime;

        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn fixture() -> (Fixture, Desktop) {
            let nonce = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = env::temp_dir().join(format!("whose-icon-{nonce}"));
            fs::create_dir(&root).unwrap();
            fs::create_dir(root.join("applications")).unwrap();
            fs::create_dir(root.join("pixmaps")).unwrap();
            let desktop = Desktop {
                roots: vec![root.clone()],
                theme: Some("Test".into()),
            };
            (Fixture(root), desktop)
        }

        #[test]
        fn desktop_icon_uses_the_main_section_and_theme_before_pixmaps() {
            let (dir, desktop) = fixture();
            let entry = dir.0.join("applications/com.microsoft.VSCode.desktop");
            fs::write(
                entry,
                "[Desktop Entry]\nIcon=editor.png\n[Desktop Action New]\nIcon=other\n",
            )
            .unwrap();
            let themed = dir.0.join("icons/Test/48x48/apps");
            fs::create_dir_all(&themed).unwrap();
            fs::write(themed.join("editor.png"), CHROMIUM).unwrap();
            assert_eq!(desktop.lookup("vscode").as_deref(), Some(CHROMIUM));
            fs::write(themed.join("editor.png"), "<svg/>").unwrap();
            assert!(desktop.lookup("vscode").is_none());
            fs::write(dir.0.join("pixmaps/editor.png"), CHROMIUM).unwrap();
            assert_eq!(desktop.lookup("vscode").as_deref(), Some(CHROMIUM));
            assert!(desktop.lookup("editor").is_none());
        }

        #[test]
        fn desktop_entries_cannot_select_arbitrary_files_or_oversized_images() {
            let (dir, desktop) = fixture();
            let entry = dir.0.join("applications/firefox.desktop");
            let outside = dir.0.join("outside.png");
            fs::write(&outside, CHROMIUM).unwrap();
            symlink(&outside, dir.0.join("pixmaps/link.png")).unwrap();
            let mut large = CHROMIUM.to_vec();
            large[16..20].copy_from_slice(&8192_u32.to_be_bytes());
            fs::write(dir.0.join("pixmaps/large.png"), large).unwrap();
            for value in [
                "../outside",
                outside.to_str().unwrap(),
                "link",
                "large",
                "file:///outside",
            ] {
                fs::write(&entry, format!("[Desktop Entry]\nIcon={value}\n")).unwrap();
                assert!(desktop.lookup("firefox").is_none(), "{value}");
            }
        }
    }
}
