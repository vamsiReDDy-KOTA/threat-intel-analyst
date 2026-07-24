import os
from pydantic import BaseModel

class Settings(BaseModel):
    PROJECT_NAME: str = "Conversational Threat Intelligence Analyst"
    VERSION: str = "1.0.0"
    
    # API Keys (Optional, system operates seamlessly in realistic mock fallback mode if unprovided)
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    OTX_API_KEY: str = os.getenv("OTX_API_KEY", "")
    SHODAN_API_KEY: str = os.getenv("SHODAN_API_KEY", "")
    NVD_API_KEY: str = os.getenv("NVD_API_KEY", "")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")

    # Security settings
    ENABLE_INJECTION_DEFENSE: bool = True
    MAX_CONTEXT_TURNS: int = 10

settings = Settings()
