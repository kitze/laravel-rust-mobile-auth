use laravel::model::model;
use laravel::time::Timestamp;

#[model(table = "mobile_auth_codes")]
pub struct MobileAuthCode {
    pub id: i64,
    #[serde(skip)]
    pub code_hash: String,
    pub user_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[model(table = "mobile_sessions")]
pub struct MobileSession {
    pub id: i64,
    #[serde(skip)]
    pub token_hash: String,
    pub user_id: String,
    pub platform: String,
    pub device_name: Option<String>,
    pub user_agent: Option<String>,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
