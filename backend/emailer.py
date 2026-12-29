from pydantic import BaseModel


class EmailRequest(BaseModel):
    to: str
    subject: str
    body: str


def send_email(req: EmailRequest) -> bool:
    # Placeholder: integrate with SMTP or a provider like SendGrid.
    # Keep as no-op for now to avoid leaking credentials.
    print(f"[Emailer] To={req.to} Subject={req.subject}\n{req.body[:120]}...")
    return True


