use std::path::PathBuf;

#[cfg(not(windows))]
pub fn home() -> String {
    env("HOME").unwrap_or_else(|| String::from("/"))
}

#[cfg(windows)]
pub fn home() -> String {
    env("USERPROFILE")
        .or_else(|| env("HOME"))
        .or_else(|| dirs::home_dir().map(|dir| dir.to_string_lossy().into_owned()))
        .unwrap_or_else(|| String::from("."))
}

pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|val| !val.is_empty())
}

pub fn config_dir() -> String {
    env("SKWD_WALL_V2_CONFIG").unwrap_or_else(|| {
        #[cfg(windows)]
        {
            let base = dirs::config_dir()
                .or_else(|| env("APPDATA").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from(home()));
            base.join("skwd-wall-v2").to_string_lossy().into_owned()
        }
        #[cfg(not(windows))]
        {
            let base = env("XDG_CONFIG_HOME").unwrap_or_else(|| format!("{}/.config", home()));
            format!("{base}/skwd-wall-v2")
        }
    })
}

pub fn config_path() -> PathBuf {
    PathBuf::from(config_dir()).join("config.json")
}

pub fn cache_dir() -> String {
    env("SKWD_WALL_V2_CACHE").unwrap_or_else(|| {
        #[cfg(windows)]
        {
            let base = dirs::cache_dir()
                .or_else(|| env("LOCALAPPDATA").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from(home()));
            base.join("skwd-wall-v2").to_string_lossy().into_owned()
        }
        #[cfg(not(windows))]
        {
            let base = env("XDG_CACHE_HOME").unwrap_or_else(|| format!("{}/.cache", home()));
            format!("{base}/skwd-wall-v2")
        }
    })
}

pub fn resolve(path: &str) -> String {
    let relative = path.strip_prefix("~/").or_else(|| {
        #[cfg(windows)]
        {
            path.strip_prefix("~\\")
        }
        #[cfg(not(windows))]
        {
            None
        }
    });
    if let Some(rest) = relative {
        #[cfg(windows)]
        {
            PathBuf::from(home()).join(rest).to_string_lossy().into_owned()
        }
        #[cfg(not(windows))]
        {
            format!("{}/{}", home(), rest)
        }
    } else if path == "~" {
        home()
    } else {
        path.to_string()
    }
}

#[cfg(test)]
#[path = "environment_tests.rs"]
mod tests;
