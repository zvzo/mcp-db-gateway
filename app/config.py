"""网关全局配置模块。"""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """从环境变量加载网关配置。"""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gateway_port: int = 8080
    admin_password: str = "admin123"
    gateway_master_key: str = ""
    data_dir: str = "./data"
    cors_origins: str = "*"

    @property
    def data_path(self) -> Path:
        """返回数据持久化目录 Path 对象并确保目录存在。"""
        path = Path(self.data_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def sqlite_db_path(self) -> Path:
        """返回网关元数据库文件路径。"""
        return self.data_path / "gateway.db"

    @property
    def master_key_path(self) -> Path:
        """返回自动生成的主密钥文件路径。"""
        return self.data_path / ".master.key"


settings = Settings()
