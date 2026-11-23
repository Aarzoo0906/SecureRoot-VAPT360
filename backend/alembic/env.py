"""Alembic environment.

The database URL is taken from application settings (DATABASE_URL in
backend/.env or the environment), never from alembic.ini, so credentials are
not duplicated. All models are imported via `app.models` so autogenerate sees
the complete metadata.
"""
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.core.config import get_settings
from app.models import Base  # noqa: F401  (imports every model module)

config = context.config

if config.config_file_name is not None:
    # Keep the app's loggers (e.g. vapt360.email) enabled when migrations run in-process (tests).
    fileConfig(config.config_file_name, disable_existing_loggers=False)

# Inject the URL at runtime unless the caller already supplied one (the test
# suite does, to migrate TEST_DATABASE_URL). Escape "%" for configparser.
if not config.get_main_option("sqlalchemy.url"):
    config.set_main_option(
        "sqlalchemy.url", get_settings().database_url.replace("%", "%%")
    )

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Emit SQL to stdout without a live connection (`alembic upgrade head --sql`)."""
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against the configured PostgreSQL database."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
