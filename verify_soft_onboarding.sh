#!/usr/bin/env bash
#
# Verify Soft Onboarding (Auth -> ActivityDB Sync)
# 100% Verification Script
#

set -e

# Configuration
AUTH_SERVICE_URL="${AUTH_SERVICE_URL:-http://localhost:8012}"
TEST_PASSWORD="SoftOnboardP@ssw0rd!"
TIMESTAMP=$(date +%s)
TEST_USER_EMAIL="soft-verify-${TIMESTAMP}@example.com"

# Database Config
DB_HOST="activity-postgres-db"
DB_USER="postgres"
AUTH_DB="idp_db"
ACTIVITY_DB="activitydb"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}🚀 Starting Soft Onboarding Verification...${NC}"
echo "Target Email: $TEST_USER_EMAIL"

# 1. Register User (Signup)
echo -e "\n[1/3] Registering user via API..."
SIGNUP_RESPONSE=$(curl -sS -X POST "$AUTH_SERVICE_URL/api/v1/auth/signup" \
    -H "Content-Type: application/json" \
    -d "{\"email\": \"$TEST_USER_EMAIL\", \"password\": \"$TEST_PASSWORD\"}")

echo "Response: $SIGNUP_RESPONSE"

# Extract User ID
USER_ID=$(echo "$SIGNUP_RESPONSE" | python3 -c "import sys, json; print(json.load(sys.stdin)['data']['user_id'])" 2>/dev/null)

if [ -z "$USER_ID" ] || [ "$USER_ID" = "null" ]; then
    echo -e "${RED}❌ Signup failed! No user_id returned.${NC}"
    exit 1
fi

echo -e "${GREEN}✓ User created with ID: $USER_ID${NC}"

# 2. Verify in Auth DB
echo -e "\n[2/3] Verifying user in Auth DB ($AUTH_DB)..."
AUTH_USER_CHECK=$(docker exec "$DB_HOST" psql -U "$DB_USER" -d "$AUTH_DB" -t -c "SELECT id FROM users WHERE id = '$USER_ID';")

if [[ "$AUTH_USER_CHECK" == *"$USER_ID"* ]]; then
    echo -e "${GREEN}✓ User found in Auth DB.${NC}"
else
    echo -e "${RED}❌ User NOT found in Auth DB!${NC}"
    exit 1
fi

# 3. Verify in Activity DB (THE CRITICAL CHECK)
echo -e "\n[3/3] Verifying user in Activity DB ($ACTIVITY_DB)..."
# We wait a moment for async propagation if any (though code is awaited)
sleep 1

ACTIVITY_USER_CHECK=$(docker exec "$DB_HOST" psql -U "$DB_USER" -d "$ACTIVITY_DB" -t -c "SELECT user_id FROM activity.users WHERE user_id = '$USER_ID';")

if [[ "$ACTIVITY_USER_CHECK" == *"$USER_ID"* ]]; then
    echo -e "${GREEN}✓ User found in Activity DB.${NC}"
    echo -e "\n${GREEN}🎉 SUCCESS: Soft Onboarding works! User was created in Activity DB immediately upon signup.${NC}"
    exit 0
else
    echo -e "${RED}❌ User NOT found in Activity DB!${NC}"
    echo -e "${RED}FAILED: Soft Onboarding sync is broken.${NC}"
    exit 1
fi
