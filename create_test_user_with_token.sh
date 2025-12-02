#!/usr/bin/env bash
#
# Create Test User with Real JWT Token - AUTH-SERVICE VERSION
#
# ✨ BEST-IN-CLASS Test User Creation Script ✨
# Creates REAL verified users in auth-service with REAL JWT tokens
# 100% Production-Ready Integration Testing
#
# Fix: Calls API for verification to trigger activitydb sync!
# Feature: Automatically exports all JWT claims as env vars
#

set -euo pipefail

# Configuration
AUTH_SERVICE_URL="${AUTH_SERVICE_URL:-http://localhost:8012}"
TEST_PASSWORD="TestP@ssw0rd2024Secure!"

# Database configuration
DB_HOST="${DB_HOST:-activity-postgres-db}"
DB_NAME="${DB_NAME:-idp_db}"
DB_USER="${DB_USER:-postgres}"

# Generate unique email
TIMESTAMP=$(date +%s)
TEST_USER_EMAIL="test-user-${TIMESTAMP}@example.com"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# Helper functions
log_info() {
    echo -e "${CYAN}[INFO]${NC} $1" >&2
}

log_success() {
    echo -e "${GREEN}✓${NC} ${BOLD}$1${NC}" >&2
}

log_error() {
    echo -e "${RED}✗${NC} ${BOLD}$1${NC}" >&2
}

log_step() {
    echo -e "${YELLOW}[STEP $1]${NC} $2" >&2
}

# Main execution
echo -e "${BLUE}🚀 Creating REAL test user in auth-service: $TEST_USER_EMAIL${NC}"

# -----------------------------------------------------------------------
# Step 1: Signup
# -----------------------------------------------------------------------
log_step "1/5" "Signing up user..."
SIGNUP_RESPONSE=$(curl -sS -X POST "$AUTH_SERVICE_URL/api/v1/auth/signup" \
    -H "Content-Type: application/json" \
    -d "{\"email\": \"$TEST_USER_EMAIL\", \"password\": \"$TEST_PASSWORD\"}")

# Extract User ID
TEST_USER_ID=$(echo "$SIGNUP_RESPONSE" | python3 -c "import sys, json; print(json.load(sys.stdin)['data']['user_id'])" 2>/dev/null)

if [ -z "$TEST_USER_ID" ]; then
    log_error "Signup failed: $SIGNUP_RESPONSE"
    exit 1
fi
log_success "Signup successful! ID: $TEST_USER_ID"

# -----------------------------------------------------------------------
# Step 2: Get verification code from DB
# -----------------------------------------------------------------------
log_step "2/5" "Retrieving verification code from DB..."
# We query the DB directly because we can't check email in this script
VERIFICATION_CODE=$(docker exec "$DB_HOST" psql -U "$DB_USER" -d "$DB_NAME" -t -c \
    "SELECT code FROM email_verification_codes WHERE user_id = '$TEST_USER_ID' AND expires_at > NOW() ORDER BY created_at DESC LIMIT 1;" | tr -d ' ')

if [ -z "$VERIFICATION_CODE" ]; then
    log_error "Could not retrieve verification code from database"
    exit 1
fi
log_success "Code retrieved: $VERIFICATION_CODE"

# -----------------------------------------------------------------------
# Step 3: Verify via API (CRITICAL STEP)
# -----------------------------------------------------------------------
log_step "3/5" "Verifying email via API (triggers ActivityDB sync)..."
VERIFY_RESPONSE=$(curl -sS -X POST "$AUTH_SERVICE_URL/api/v1/auth/verify-email" \
    -H "Content-Type: application/json" \
    -d "{\"email\": \"$TEST_USER_EMAIL\", \"code\": \"$VERIFICATION_CODE\"}")

VERIFY_SUCCESS=$(echo "$VERIFY_RESPONSE" | python3 -c "import sys, json; print(json.load(sys.stdin).get('success', False))" 2>/dev/null)

if [ "$VERIFY_SUCCESS" != "True" ]; then
    log_error "Verification failed: $VERIFY_RESPONSE"
    exit 1
fi
log_success "Email verified via API"

# -----------------------------------------------------------------------
# Step 4: Login
# -----------------------------------------------------------------------
log_step "4/5" "Logging in..."
LOGIN_RESPONSE=$(curl -sS -X POST "$AUTH_SERVICE_URL/api/v1/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\": \"$TEST_USER_EMAIL\", \"password\": \"$TEST_PASSWORD\"}")

TEST_ACCESS_TOKEN=$(echo "$LOGIN_RESPONSE" | python3 -c "import sys, json; print(json.load(sys.stdin)['data']['access_token'])" 2>/dev/null)

if [ -z "$TEST_ACCESS_TOKEN" ]; then
    log_error "Login failed"
    exit 1
fi
log_success "Login successful!"

# -----------------------------------------------------------------------
# Step 5: Extract ALL JWT Variables (Header & Payload)
# -----------------------------------------------------------------------
log_step "5/5" "Extracting all variables from JWT Access Token..."

# We gebruiken een Python one-liner om de token te decoderen en exports te printen
# die we vervolgens uitvoeren met 'eval'.
eval $(python3 -c "
import sys, json, base64, time

try:
    token = '$TEST_ACCESS_TOKEN'
    parts = token.split('.')
    
    if len(parts) < 2:
        sys.exit(1)

    # Functie om base64 padding toe te voegen indien nodig
    def decode_part(part):
        part += '=' * (4 - len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part))

    # Decode Payload (het tweede deel)
    payload = decode_part(parts[1])

    # Loop door alle items en maak export statements
    for key, value in payload.items():
        # Maak de key uppercase voor bash conventie (bv. org_id -> JWT_ORG_ID)
        env_var_name = f'JWT_{key.upper()}'
        
        # Zet list/dict om naar json string, anders gewoon string
        if isinstance(value, (list, dict)):
            val_str = json.dumps(value)
        else:
            val_str = str(value)
            
        # Print het export commando dat bash zo dadelijk uitvoert
        print(f\"export {env_var_name}='{val_str}'\")

except Exception as e:
    print(f\"echo 'Error decoding JWT: {e}'\", file=sys.stderr)
")

# -----------------------------------------------------------------------
# Summary Output
# -----------------------------------------------------------------------
echo ""
log_success "🎉 TEST USER CREATED & TOKEN PARSED SUCCESSFULLY!"
echo ""
echo -e "${CYAN}User Details:${NC}"
echo "  ID:            $TEST_USER_ID"
echo "  Email:         $TEST_USER_EMAIL"
echo "  Password:      $TEST_PASSWORD"
echo ""
echo -e "${CYAN}Decoded JWT Claims (Available as Env Vars):${NC}"
echo "  JWT_SUB:       ${JWT_SUB:-N/A} (User ID)"
echo "  JWT_EMAIL:     ${JWT_EMAIL:-N/A}"
echo "  JWT_ORG_ID:    ${JWT_ORG_ID:-None}"
echo "  JWT_ROLES:     ${JWT_ROLES:-[]}"
echo "  JWT_ISS:       ${JWT_ISS:-N/A}"
echo "  JWT_EXP:       $(date -d @${JWT_EXP} '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo $JWT_EXP)"
echo ""
echo -e "${CYAN}Full Access Token:${NC}"
echo "export TEST_ACCESS_TOKEN='$TEST_ACCESS_TOKEN'"
echo ""

# Export standard variables for script sourcing
export TEST_USER_ID
export TEST_USER_EMAIL
export TEST_ACCESS_TOKEN
