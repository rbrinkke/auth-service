import pytest
from unittest.mock import MagicMock, patch, AsyncMock
from app.services.user_service import UserService
from app.models import User, EmailVerificationCode
from app.core.exceptions import UserNotFoundError, InvalidVerificationCodeError
import uuid
from datetime import datetime, timezone

@pytest.mark.asyncio
async def test_verify_email_triggers_activity_creation_unit():
    """
    Unit test: verify_email triggers activity user creation.
    Fully mocked, no DB required.
    """
    # 1. Setup Mocks for IDP DB
    mock_db_session = AsyncMock()
    # FIX: db.add is synchronous, so we must ensure the mock is synchronous too
    mock_db_session.add = MagicMock() 
    mock_redis = AsyncMock()
    
    # Mock user lookup result
    user_id = uuid.uuid4()
    org_id = uuid.uuid4()
    mock_user = MagicMock(spec=User)
    mock_user.id = user_id
    mock_user.default_org_id = org_id
    mock_user.is_verified = False
    
    # Mock verification code lookup result
    mock_verification_code = MagicMock(spec=EmailVerificationCode)
    
    # Configure execute results for db.execute()
    # 1st call: Select User -> returns Result object with scalar_one_or_none
    # 2nd call: Select Code -> returns Result object
    # 3rd call: Delete Code -> returns Result object
    
    mock_result_user = MagicMock()
    mock_result_user.scalar_one_or_none.return_value = mock_user
    
    mock_result_code = MagicMock()
    mock_result_code.scalar_one_or_none.return_value = mock_verification_code
    
    mock_result_delete = MagicMock()

    # side_effect for execute to return different results in order
    mock_db_session.execute.side_effect = [
        mock_result_user,  # Select User
        mock_result_code,  # Select Code
        mock_result_delete # Delete Code
    ]

    # 2. Setup Mocks for Activity DB (The core test target)
    mock_activity_session = AsyncMock()
    mock_activity_cm = AsyncMock()
    mock_activity_cm.__aenter__.return_value = mock_activity_session
    mock_activity_cm.__aexit__.return_value = None
    
    # 3. Run Test
    with patch("app.services.user_service.AsyncActivitySessionLocal", return_value=mock_activity_cm):
        service = UserService(mock_db_session, mock_redis)
        
        # Act
        await service.verify_email("test@example.com", "123456")
        
        # Assertions
        
        # 1. Check IDP DB interactions
        assert mock_user.is_verified is True
        assert mock_db_session.commit.called
        
        # 2. Check Activity DB interactions (CRITICAL)
        assert mock_activity_session.execute.called
        call_args = mock_activity_session.execute.call_args
        sql_statement = call_args[0][0]
        params = call_args[0][1] if len(call_args[0]) > 1 else call_args[1]
        
        assert "INSERT INTO activity.users" in str(sql_statement)
        assert params["user_id"] == user_id
        assert params["org_id"] == org_id
        assert mock_activity_session.commit.called


@pytest.mark.asyncio
async def test_verify_email_handles_activity_db_failure_unit():
    """
    Unit test: verify_email succeeds even if activity DB fails.
    """
    # 1. Setup Mocks
    mock_db_session = AsyncMock()
    # FIX: db.add is synchronous, so we must ensure the mock is synchronous too
    mock_db_session.add = MagicMock()
    mock_redis = AsyncMock()
    
    user_id = uuid.uuid4()
    mock_user = MagicMock(spec=User)
    mock_user.id = user_id
    mock_user.is_verified = False
    
    mock_result_user = MagicMock()
    mock_result_user.scalar_one_or_none.return_value = mock_user
    
    mock_result_code = MagicMock()
    mock_result_code.scalar_one_or_none.return_value = MagicMock(spec=EmailVerificationCode)
    
    mock_db_session.execute.side_effect = [
        mock_result_user,
        mock_result_code,
        MagicMock() # Delete
    ]

    # 2. Mock Activity DB Failure
    mock_activity_session = AsyncMock()
    mock_activity_session.execute.side_effect = Exception("DB Down")
    
    mock_activity_cm = AsyncMock()
    mock_activity_cm.__aenter__.return_value = mock_activity_session
    mock_activity_cm.__aexit__.return_value = None
    
    with patch("app.services.user_service.AsyncActivitySessionLocal", return_value=mock_activity_cm):
        service = UserService(mock_db_session, mock_redis)
        
        # Act - Should NOT raise exception
        try:
            await service.verify_email("test@example.com", "123456")
        except Exception as e:
            pytest.fail(f"Should not raise exception: {e}")
            
        # Assert
        assert mock_user.is_verified is True # User still verified
        assert mock_db_session.commit.called # IDP DB committed