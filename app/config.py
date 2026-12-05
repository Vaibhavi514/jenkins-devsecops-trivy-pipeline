import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AppConfig:
    app_name: str
    app_env: str
    app_version: str
    port: int
    max_critical_vulns: int
    max_high_vulns: int

    @classmethod
    def from_env(cls) -> "AppConfig":
        return cls(
            app_name=os.getenv("APP_NAME", "devsecops-release-gate-api"),
            app_env=os.getenv("APP_ENV", "production"),
            app_version=os.getenv("APP_VERSION", "1.0.0"),
            port=int(os.getenv("PORT", "8080")),
            max_critical_vulns=int(os.getenv("MAX_CRITICAL_VULNS", "0")),
            max_high_vulns=int(os.getenv("MAX_HIGH_VULNS", "5")),
        )
