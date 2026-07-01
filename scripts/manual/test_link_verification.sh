#!/bin/bash
set -e

BASE_URL="http://localhost:8012/api/v1"
EMAIL="test-link-$(date +%s)@example.com"

echo "=== Testing Link Verification Flow ==="
echo "Email: $EMAIL"
echo ""

# 1. Signup
echo "1. Testing signup..."
SIGNUP_RESPONSE=$(curl -s -X POST "${BASE_URL}/auth/signup" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"SecurePass123!\",\"full_name\":\"Link Test User\"}")

echo "Signup response: $SIGNUP_RESPONSE"
echo ""

# Extract user_id and access_token
USER_ID=$(echo "$SIGNUP_RESPONSE" | grep -o '"user_id":"[^"]*"' | cut -d'"' -f4)
ACCESS_TOKEN=$(echo "$SIGNUP_RESPONSE" | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4)

if [ -z "$USER_ID" ]; then
    echo "ERROR: Failed to extract user_id from signup response"
    exit 1
fi

echo "User ID: $USER_ID"
echo "Got access token (soft onboarding enabled): ${ACCESS_TOKEN:0:20}..."
echo ""

# 2. Check verification code in database
echo "2. Checking database for verification token..."
TOKEN_DATA=$(docker exec activity-postgres-db psql -U postgres -d idp_db -t -c \
  "SELECT token, code, expires_at FROM email_verification_codes WHERE user_id = '$USER_ID';")

echo "Token data: $TOKEN_DATA"
TOKEN=$(echo "$TOKEN_DATA" | awk '{print $1}' | tr -d ' ')

if [ -z "$TOKEN" ] || [ "$TOKEN" = "" ]; then
    echo "ERROR: No token found in database"
    exit 1
fi

echo "Found verification token: $TOKEN"
echo ""

# 3. Verify email with token (simulating link click)
echo "3. Verifying email with link token..."
VERIFY_RESPONSE=$(curl -s -X GET "${BASE_URL}/auth/verify/${TOKEN}")

echo "Verify response: $VERIFY_RESPONSE"
echo ""

# 4. Check user is_verified status
echo "4. Checking user verification status..."
VERIFIED_STATUS=$(docker exec activity-postgres-db psql -U postgres -d idp_db -t -c \
  "SELECT is_verified FROM users WHERE id = '$USER_ID';")

echo "Is verified: $VERIFIED_STATUS"
echo ""

# 5. Login to get new tokens (should work now)
echo "5. Testing login after verification..."
LOGIN_RESPONSE=$(curl -s -X POST "${BASE_URL}/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"SecurePass123!\"}")

echo "Login response: $LOGIN_RESPONSE"
echo ""

# 6. Test protected endpoint
echo "6. Testing protected endpoint access..."
ME_RESPONSE=$(curl -s -X GET "${BASE_URL}/users/me" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}")

echo "Protected endpoint response: $ME_RESPONSE"
echo ""

echo "=== Link Verification Test Complete ==="
