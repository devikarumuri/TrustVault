"""Application entry point for TrustVault."""

import os

from dotenv import load_dotenv

load_dotenv(override=False)

from app import create_app

config_name = os.environ.get("FLASK_ENV", "development")
app = create_app(config_name=config_name)


if __name__ == "__main__":
    app.run(debug=app.config.get("DEBUG", False))
