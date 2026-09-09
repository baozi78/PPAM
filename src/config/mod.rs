mod database;
pub(crate) mod fixed_keys;
mod server;

use anyhow::Context;
use config::Config;
use config::FileFormat;
use serde::Deserialize;
use std::sync::LazyLock;

pub use server::ServerConfig;

static CONFIG: LazyLock<AppConfig> =
    LazyLock::new(|| AppConfig::load().expect("Failed to load app config"));
#[derive(Deserialize, Debug)]
pub struct AppConfig {
    server: server::ServerConfig,
    database: database::DatabaseConfig,
}

impl AppConfig {
    pub fn load() -> anyhow::Result<Self> {
        Config::builder()
            .add_source(
                config::File::with_name("application")
                    .format(FileFormat::Yaml)
                    .required(true),
            )
            .add_source(
                config::Environment::with_prefix("APP")
                    .try_parsing(true)
                    .separator("_")
                    .list_separator(","),
            )
            .build()
            .with_context(|| anyhow::anyhow!("Couldn't load config"))?
            .try_deserialize()
            .with_context(|| anyhow::anyhow!("Couldn't load config"))
    }

    pub fn server(&self) -> &server::ServerConfig {
        &self.server
    }
    pub fn database(&self) -> &database::DatabaseConfig {
        &self.database
    }
}
pub fn get() -> &'static AppConfig {
    &CONFIG
}
