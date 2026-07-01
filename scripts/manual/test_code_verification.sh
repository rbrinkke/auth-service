#!/bin/bash
set -e

BASE_URL="http://localhost:8012/api/v1"
EMAIL="test-code-$(date +%s)@example.com"

echo "=== Testing Code Verification Flow ==="
echo "Email: $EMAIL"
echo ""

# 1. Change VERIFICATION_METHOD to 'code' temporarily
echo "1. Switching to code verification method..."
docker compose exec -T app sh -c 'grep -q "VERIFICATION_METHOD=link" .env && sed -i "s/VERIFICATION_METHOD=link/VERIFICATION_METHOD=code/" .env || echo "Already using code method"'

# 2. Restart to pick up new config
echo "2. Restarting service to apply config..."
docker compose restart app > /dev/null 2>&1
sleep 3

# 3. Verify config changed
echo "3. Verifying configuration..."
CURRENT_METHOD=$(docker compose exec -T app python -c "from app.core.config import settings; print(settings.VERIFICATION_METHOD)")
echo "Current verification method: $CURRENT_METHOD"
echo ""

# 4. Signup
echo "4. Testing signup..."
SIGNUP_RESPONSE=$(curl -s -X POST "${BASE_URL}/auth/signup" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"SecurePass123!\",\"full_name\":\"Code Test User\"}")

echo "Signup response: $SIGNUP_RESPONSE"
echo ""

# Extract user_id
USER_ID=$(echo "$SIGNUP_RESPONSE" | grep -o '"user_id":"[^"]*"' | cut -d'"' -f4)

if [ -z "$USER_ID" ]; then
    echo "ERROR: Failed to extract user_id from signup response"
    exit 1
fi

echo "User ID: $USER_ID"
echo ""

# 5. Get verification code from database
echo "5. Retrieving verification code from database..."
CODE_DATA=$(docker exec activity-postgres-db psql -U postgres -d idp_db -t -c \
  "SELECT code, token, expires_at FROM email_verification_codes WHERE user_id = '$USER_ID';")

echo "Code data: $CODE_DATA"
CODE=$(echo "$CODE_DATA" | awk '{print $1}' | tr -d ' ')

if [ -z "$CODE" ] || [ "$CODE" = "" ]; then
    echo "ERROR: No code found in database"
    exit 1
fi

echo "Found verification code: $CODE"
echo ""

# 6. Verify email with code
echo "6. Verifying email with 6-digit code..."
VERIFY_RESPONSE=$(curl -s -X POST "${BASE_URL}/auth/verify-email" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${EMAIL}\",\"code\":\"${CODE}\"}")

echo "Verify response: $VERIFY_RESPONSE"
echo ""

# 7. Check user is_verified status
echo "7. Checking user verification status..."
VERIFIED_STATUS=$(docker exec activity-postgres-db psql -U postgres -d idp_db -t -c \
  "SELECT is_verified FROM users WHERE id = '$USER_ID';")

echo "Is verified: $VERIFIED_STATUS"
echo ""

# 8. Login to confirm full access
echo "8. Testing login after verification..."
LOGIN_RESPONSE=$(curl -s -X POST "${BASE_URL}/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"SecurePass123!\"}")

echo "Login response: $LOGIN_RESPONSE"
echo ""

# 9. Restore link verification method
echo "9. Restoring link verification method..."
docker compose exec -T app sh -c 'sed -i "s/VERIFICATION_METHOD=code/VERIFICATION_METHOD=link/" .env'
docker compose restart app > /dev/null 2>&1
sleep 3

echo "=== Code Verification Test Complete ==="
