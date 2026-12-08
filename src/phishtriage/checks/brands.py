from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Brand:
    name: str
    keywords: tuple[str, ...]
    domains: tuple[str, ...]


BRANDS: tuple[Brand, ...] = (
    Brand(
        name="PayPal",
        keywords=("paypal",),
        domains=("paypal.com", "paypal.me"),
    ),
    Brand(
        name="Microsoft",
        keywords=("microsoft", "office365", "outlook", "onedrive", "sharepoint"),
        domains=(
            "microsoft.com",
            "office.com",
            "office365.com",
            "outlook.com",
            "live.com",
            "hotmail.com",
            "microsoftonline.com",
            "sharepoint.com",
            "onedrive.com",
        ),
    ),
    Brand(
        name="Apple",
        keywords=("apple", "icloud"),
        domains=("apple.com", "icloud.com"),
    ),
    Brand(
        name="Google",
        keywords=("google", "gmail"),
        domains=("google.com", "gmail.com", "youtube.com"),
    ),
    Brand(
        name="Amazon",
        keywords=("amazon",),
        domains=("amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca"),
    ),
    Brand(
        name="Netflix",
        keywords=("netflix",),
        domains=("netflix.com",),
    ),
    Brand(
        name="DocuSign",
        keywords=("docusign",),
        domains=("docusign.com", "docusign.net"),
    ),
    Brand(
        name="DHL",
        keywords=("dhl",),
        domains=("dhl.com", "dhl.de"),
    ),
    Brand(
        name="FedEx",
        keywords=("fedex",),
        domains=("fedex.com",),
    ),
    Brand(
        name="UPS",
        keywords=("ups",),
        domains=("ups.com",),
    ),
    Brand(
        name="USPS",
        keywords=("usps",),
        domains=("usps.com",),
    ),
    Brand(
        name="Facebook",
        keywords=("facebook",),
        domains=("facebook.com", "fb.com"),
    ),
    Brand(
        name="Instagram",
        keywords=("instagram",),
        domains=("instagram.com",),
    ),
    Brand(
        name="LinkedIn",
        keywords=("linkedin",),
        domains=("linkedin.com",),
    ),
    Brand(
        name="Adobe",
        keywords=("adobe",),
        domains=("adobe.com",),
    ),
    Brand(
        name="Dropbox",
        keywords=("dropbox",),
        domains=("dropbox.com",),
    ),
    Brand(
        name="Coinbase",
        keywords=("coinbase",),
        domains=("coinbase.com",),
    ),
    Brand(
        name="Chase",
        keywords=("chase",),
        domains=("chase.com",),
    ),
    Brand(
        name="Wells Fargo",
        keywords=("wellsfargo",),
        domains=("wellsfargo.com",),
    ),
    Brand(
        name="Bank of America",
        keywords=("bankofamerica",),
        domains=("bankofamerica.com",),
    ),
    Brand(
        name="Visa",
        keywords=("visa",),
        domains=("visa.com",),
    ),
    Brand(
        name="Mastercard",
        keywords=("mastercard",),
        domains=("mastercard.com",),
    ),
    Brand(
        name="MetaMask",
        keywords=("metamask",),
        domains=("metamask.io",),
    ),
    Brand(
        name="OKX",
        keywords=("okx",),
        domains=("okx.com",),
    ),
    Brand(
        name="Binance",
        keywords=("binance",),
        domains=("binance.com",),
    ),
    Brand(
        name="Ledger",
        keywords=("ledger",),
        domains=("ledger.com",),
    ),
)
