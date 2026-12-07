from __future__ import annotations

from datetime import datetime
from decimal import Decimal

from pydantic import BaseModel, Field, field_validator

ISO_CURRENCIES = {"QAR", "USD", "EUR", "GBP", "SAR", "AED", "KWD", "BHD", "OMR", "INR"}


class PaymentRequest(BaseModel):
    amount: Decimal = Field(gt=0, max_digits=15, decimal_places=3)
    currency: str
    card_number: str = Field(min_length=13, max_length=23)
    cardholder_name: str = Field(min_length=2, max_length=100)
    beneficiary_iban: str = Field(min_length=15, max_length=34)
    reference: str = Field(default="", max_length=140)

    @field_validator("currency")
    @classmethod
    def known_currency(cls, v: str) -> str:
        v = v.upper()
        if v not in ISO_CURRENCIES:
            raise ValueError("unsupported currency")
        return v

    @field_validator("beneficiary_iban")
    @classmethod
    def valid_iban(cls, v: str) -> str:
        iban = v.replace(" ", "").upper()
        if not iban[:2].isalpha() or not iban[2:4].isdigit():
            raise ValueError("invalid IBAN")
        rearranged = iban[4:] + iban[:4]
        numeric = "".join(str(int(c, 36)) for c in rearranged)
        if int(numeric) % 97 != 1:
            raise ValueError("invalid IBAN checksum")
        return iban


class CardView(BaseModel):
    token: str
    last4: str
    brand: str


class PaymentView(BaseModel):
    id: str
    status: str
    amount: Decimal
    currency: str
    card: CardView
    beneficiary_iban: str
    reference: str
    created_at: datetime
