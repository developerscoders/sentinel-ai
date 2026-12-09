from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    database_url: str = "sqlite:///./sentinel.db"
    qwen_enabled: bool = False
    qwen_model: str = "Qwen/Qwen3-0.6B"
    allowed_tools: str = "calculator,search_docs"
    cors_origins: str = "http://localhost:3000"
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    @property
    def allowed_tool_names(self):
        return {x.strip() for x in self.allowed_tools.split(",") if x.strip()}

    @property
    def cors_origin_list(self):
        return [x.strip() for x in self.cors_origins.split(",") if x.strip()]

settings = Settings()
