"""Run the API with Gunicorn: python app.py."""

from gunicorn.app.base import BaseApplication

from secure_api import create_app


class ApiServer(BaseApplication):
    def load_config(self):
        self.cfg.set("bind", "127.0.0.1:8080")
        self.cfg.set("accesslog", "-")

    def load(self):
        return create_app()


if __name__ == "__main__":
    ApiServer().run()
