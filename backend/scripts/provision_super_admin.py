"""Secure CLI script to provision or promote the initial SUPER_ADMIN owner account.

Usage (run from backend/ directory with SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY set in .env):
    python -m scripts.provision_super_admin --email owner@example.com --name "Shyam Simha"
"""

import argparse
import asyncio
import getpass
import os
import sys

import asyncpg
import httpx
from dotenv import load_dotenv


async def provision_super_admin(email: str, full_name: str, password: str) -> None:
    load_dotenv(".env")
    supabase_url = (os.getenv("SUPABASE_URL") or "").strip().rstrip("/")
    service_key = (os.getenv("SUPABASE_SERVICE_ROLE_KEY") or "").strip()
    db_url = (os.getenv("SUPABASE_DB_URL") or os.getenv("DATABASE_URL") or "").strip()

    if not supabase_url or not service_key or "your_" in service_key.lower():
        print("ERROR: SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be configured in backend/.env.", file=sys.stderr)
        sys.exit(1)

    headers = {
        "apikey": service_key,
        "Authorization": f"Bearer {service_key}",
        "Content-Type": "application/json",
    }
    normalized_email = email.strip().lower()

    async with httpx.AsyncClient(timeout=15.0) as client:
        # Check if user already exists in Supabase Auth
        list_resp = await client.get(f"{supabase_url}/auth/v1/admin/users?per_page=200", headers=headers)
        list_resp.raise_for_status()
        users = list_resp.json().get("users", [])
        existing = next((u for u in users if (u.get("email") or "").lower() == normalized_email), None)

        if existing:
            user_id = existing["id"]
            upd_resp = await client.put(
                f"{supabase_url}/auth/v1/admin/users/{user_id}",
                headers=headers,
                json={
                    "app_metadata": {"role": "SUPER_ADMIN", "account_status": "ACTIVE"},
                    "user_metadata": {"full_name": full_name},
                    "ban_duration": "none",
                },
            )
            upd_resp.raise_for_status()
            print(f"Promoted existing Supabase Auth user '{normalized_email}' ({user_id}) to SUPER_ADMIN.")
        else:
            if len(password) < 8:
                print("ERROR: Password must be at least 8 characters.", file=sys.stderr)
                sys.exit(1)
            create_resp = await client.post(
                f"{supabase_url}/auth/v1/admin/users",
                headers=headers,
                json={
                    "email": normalized_email,
                    "password": password,
                    "email_confirm": True,
                    "user_metadata": {"full_name": full_name},
                    "app_metadata": {"role": "SUPER_ADMIN", "account_status": "ACTIVE"},
                },
            )
            create_resp.raise_for_status()
            user_id = create_resp.json()["id"]
            print(f"Created new SUPER_ADMIN user '{normalized_email}' ({user_id}).")

    if db_url and "your-project-id" not in db_url.lower():
        conn = await asyncpg.connect(db_url, ssl="require")
        try:
            await conn.execute(
                """
                INSERT INTO public.profiles (id, email, full_name, role, account_status, auth_provider)
                VALUES ($1::uuid, $2, $3, 'SUPER_ADMIN', 'ACTIVE', 'email')
                ON CONFLICT (id) DO UPDATE SET
                    email = EXCLUDED.email,
                    full_name = EXCLUDED.full_name,
                    role = 'SUPER_ADMIN',
                    account_status = 'ACTIVE',
                    updated_at = timezone('utc', now())
                """,
                user_id,
                normalized_email,
                full_name,
            )
            print("Synced SUPER_ADMIN profile in public.profiles.")
        finally:
            await conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision initial SUPER_ADMIN account in Supabase.")
    parser.add_argument("--email", required=True, help="Email address for the SUPER_ADMIN account")
    parser.add_argument("--name", required=True, help="Full name for the SUPER_ADMIN account")
    args = parser.parse_args()

    password = getpass.getpass("Enter password (min 8 chars, leave empty if promoting existing user): ")
    asyncio.run(provision_super_admin(args.email, args.name, password))


if __name__ == "__main__":
    main()
