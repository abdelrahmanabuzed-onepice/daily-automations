import ssl
from unittest.mock import MagicMock, patch

from daily_automations.core.config import AppConfig
from daily_automations.core.delivery import send_gmail_digest


def test_starttls_precedes_authentication_and_delivery(tmp_path):
    cfg = AppConfig.from_workspace(tmp_path, load_dotenv=False)
    cfg.gmail_user, cfg.gmail_app_pass, cfg.gmail_smtp_port = 'owner@example.com', 'synthetic', 587
    smtp = MagicMock()
    with patch('smtplib.SMTP') as factory:
        factory.return_value.__enter__.return_value = smtp
        result = send_gmail_digest(cfg, 'Test', '<p>Test</p>', 'Test')
    assert result['sent']
    assert [c[0] for c in smtp.method_calls] == ['ehlo', 'starttls', 'ehlo', 'login', 'send_message']
    context = smtp.starttls.call_args.kwargs['context']
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED


def test_failed_starttls_never_authenticates_or_sends(tmp_path):
    cfg = AppConfig.from_workspace(tmp_path, load_dotenv=False)
    cfg.gmail_user, cfg.gmail_app_pass, cfg.gmail_smtp_port = 'owner@example.com', 'synthetic', 587
    smtp = MagicMock()
    smtp.starttls.side_effect = ssl.SSLCertVerificationError('synthetic verification failure')
    with patch('smtplib.SMTP') as factory:
        factory.return_value.__enter__.return_value = smtp
        result = send_gmail_digest(cfg, 'Test', '<p>Test</p>', 'Test')
    assert not result['sent']
    smtp.login.assert_not_called()
    smtp.send_message.assert_not_called()
