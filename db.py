# db.py
import os
import sqlite3
from contextlib import contextmanager


def is_postgres() -> bool:
    url = os.getenv("DATABASE_URL", "")
    return url.startswith("postgres://") or url.startswith("postgresql://")


def sqlite_path() -> str:
    return os.getenv("QLUX_DB_PATH", "/tmp/qlux_clearing.db")


@contextmanager
def get_conn():
    if is_postgres():
        import psycopg  # requirements.txt に psycopg[binary] を追加する想定

        conn = psycopg.connect(os.environ["DATABASE_URL"])
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        path = sqlite_path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        conn = sqlite3.connect(path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
