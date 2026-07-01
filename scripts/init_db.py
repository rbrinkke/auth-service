import asyncio
import os
import sys

import asyncpg

# Target DB settings, read from the environment with local-dev defaults.
# We connect to the 'postgres' database first in order to create the target DB.

DB_HOST = os.getenv("POSTGRES_HOST", "localhost")
DB_PORT = int(os.getenv("POSTGRES_PORT", "5432"))
DB_USER = os.getenv("POSTGRES_USER", "postgres")
DB_PASSWORD = os.getenv("POSTGRES_PASSWORD", "postgres")
TARGET_DB = os.getenv("POSTGRES_DB", "idp_db")


async def create_database():
    print(f"Attempting to connect to {DB_HOST}:{DB_PORT} as user '{DB_USER}'...")

    try:
        # Connect to the default 'postgres' database
        sys_conn = await asyncpg.connect(
            user=DB_USER,
            password=DB_PASSWORD,
            database="postgres",
            host=DB_HOST,
            port=DB_PORT,
        )
    except Exception as e:
        print(f"Error connecting to postgres instance: {e}")
        sys.exit(1)

    try:
        # Check if database exists
        print(f"Checking if database '{TARGET_DB}' exists...")
        exists = await sys_conn.fetchval(
            "SELECT 1 FROM pg_database WHERE datname = $1", TARGET_DB
        )

        if not exists:
            print(f"Database '{TARGET_DB}' does not exist. Creating...")
            # CREATE DATABASE cannot run inside a transaction block
            # asyncpg usually doesn't start one implicitly for 'execute' unless configured?
            # But let's just try. asyncpg connection is autocommit by default for simple executes?
            # Actually, asyncpg doesn't support autocommit param in connect, but execute() runs outside transaction unless 'async with conn.transaction():' is used.
            await sys_conn.execute(f'CREATE DATABASE "{TARGET_DB}"')
            print(f"Database '{TARGET_DB}' created successfully.")
        else:
            print(f"Database '{TARGET_DB}' already exists.")

    except Exception as e:
        print(f"Error checking/creating database: {e}")
        sys.exit(1)
    finally:
        await sys_conn.close()


if __name__ == "__main__":
    asyncio.run(create_database())
