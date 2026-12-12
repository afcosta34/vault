"""Create the initial database schema before starting web workers."""

from sqlalchemy import text

from services.database import create_database, initialize_database


POSTGRES_SCHEMA_LOCK_ID = 814_102_553


def main() -> None:
    """Run non-destructive table creation under a PostgreSQL advisory lock."""
    database = create_database()
    with database.engine.begin() as connection:
        connection.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": POSTGRES_SCHEMA_LOCK_ID},
        )
        initialize_database(connection)


if __name__ == "__main__":
    main()