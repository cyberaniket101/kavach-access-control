"""KAVACH backend configuration — env-driven, secrets never in code."""
from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    # app
    app_name: str = "KAVACH"
    env: str = "dev"
    api_prefix: str = "/v1"

    # chain
    rpc_url: str = "http://127.0.0.1:8545"
    chain_id: int = 31337
    relayer_private_key: str = ""          # .env ONLY — never log, never CLI
    did_registry_addr: str = ""
    access_control_addr: str = ""
    asset_registry_addr: str = ""
    asset_nft_addr: str = ""
    audit_anchor_addr: str = ""

    # session
    session_ttl_seconds: int = 900         # 15 min
    session_signing_key: str = ""          # Ed25519 seed hex; .env only
    nonce_ttl_seconds: int = 90

    # db / cache / storage
    database_url: str = "postgresql+asyncpg://kavach:kavach@localhost:5432/kavach"
    redis_url: str = "redis://localhost:6379/0"
    storage_endpoint: str = "http://localhost:9000"
    storage_access_key: str = ""
    storage_secret_key: str = ""
    storage_bucket: str = "kavach-assets"

    # KMS (envelope): master key 32-byte hex for MVP dev; production = KMS/HSM
    kms_master_key_hex: str = ""           # .env only

    # risk engine
    netra_model_path: str = "models/netra_if.joblib"
    risk_band_thresholds: str = "35,65,85"  # LOW<35, MED<65, HIGH<85, CRIT>=85

    # AI copilot
    drishti_llm_endpoint: str = ""
    drishti_llm_api_key: str = ""          # .env only

    # NVIDIA API integration
    nvidia_api_key: str = ""
    nvidia_base_url: str = "https://integrate.api.nvidia.com/v1"
    nvidia_model: str = "moonshotai/kimi-k3"
    nvidia_fallback_model: str = "meta/llama-3.2-11b-vision-instruct"

    # audit sealing
    seal_batch_size: int = 500
    seal_interval_seconds: int = 900       # 15 min

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()
