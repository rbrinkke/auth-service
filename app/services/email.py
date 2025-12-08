from abc import ABC, abstractmethod
from typing import Any
import aiosmtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from app.core.config import settings

class EmailProvider(ABC):
    """
    Abstract base class for email providers.
    """
    @abstractmethod
    async def send_email(self, to: str, subject: str, body: str) -> bool:
        """
        Send an email to the specified recipient.
        """
        pass

    async def send_verification_email(self, to: str, token: str) -> bool:
        """
        Send a verification email with link or code based on VERIFICATION_METHOD.
        """
        subject = f"Verify your email for {settings.APP_NAME}"

        if settings.VERIFICATION_METHOD == "code":
            # 6-digit code method
            body = f"Your verification code is: {token}\n\nThis code expires in {settings.VERIFICATION_CODE_EXPIRY_MINUTES} minutes."
        else:
            # UUID link method
            link = f"{settings.FRONTEND_URL}/verify?token={token}"
            body = f"Please click the link to verify your email:\n\n{link}\n\nThis link expires in {settings.SOFT_ONBOARDING_HOURS} hours."

        return await self.send_email(to, subject, body)

    async def send_password_reset_email(self, to: str, token: str) -> bool:
        """
        Send a password reset email with a link.
        """
        link = f"{settings.ISSUER_URL}/reset-password?token={token}"
        subject = f"Reset your password for {settings.APP_NAME}"
        body = f"Please click the link to reset your password: {link}\nIf you did not request this, please ignore this email."
        return await self.send_email(to, subject, body)


class ConsoleEmailProvider(EmailProvider):
    """
    Email provider that prints emails to the console.
    Useful for development and testing.
    """
    async def send_email(self, to: str, subject: str, body: str) -> bool:
        print(f"--- EMAIL START ---")
        print(f"To: {to}")
        print(f"From: {settings.FROM_EMAIL}")
        print(f"Subject: {subject}")
        print(f"Body:\n{body}")
        print(f"--- EMAIL END ---")
        return True


class SMTPEmailProvider(EmailProvider):
    """
    Email provider that sends emails via SMTP.
    Works with Mailhog, real SMTP servers, etc.
    """
    async def send_email(self, to: str, subject: str, body: str) -> bool:
        try:
            message = MIMEMultipart()
            message["From"] = settings.FROM_EMAIL
            message["To"] = to
            message["Subject"] = subject
            message.attach(MIMEText(body, "plain"))

            await aiosmtplib.send(
                message,
                hostname=settings.SMTP_HOST,
                port=settings.SMTP_PORT,
                timeout=10,
            )
            print(f"Email sent to {to} via SMTP")
            return True
        except Exception as e:
            print(f"Failed to send email to {to}: {e}")
            return False


def get_email_provider() -> EmailProvider:
    """
    Factory function to get the configured email provider.
    """
    provider = settings.EMAIL_PROVIDER.lower()
    if provider == "console":
        return ConsoleEmailProvider()
    elif provider == "smtp":
        return SMTPEmailProvider()
    else:
        # Default to console
        return ConsoleEmailProvider()
