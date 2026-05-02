from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Login Risk POC"
    host: str = "127.0.0.1"
    port: int = 8000
    sqlite_url: str = "sqlite:///./login_risk_poc.db"
    secret_key: str = "change-me"
    access_token_expire_minutes: int = 60

    llm_provider: str = "huggingface"

    # Groq
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"

    # OpenAI
    openai_api_key: str = ""
    openai_model: str = "gpt-4.1-mini"

    # Hugging Face
    huggingface_api_key: str = ""
    huggingface_model: str = "mistralai/Mistral-7B-Instruct-v0.3"
    huggingface_base_url: str = "https://api-inference.huggingface.co/models"

    medium_risk_threshold: int = 40
    high_risk_threshold: int = 70
    team_alert_webhook: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()