"""Reproducible R2 dataset preparation for URL and Indian scam message classification.

Combines public verified datasets (OpenPhish, Phishing.Database, Tranco top domains,
UCI SMS Spam Collection, and Faizan public malicious URLs) with a curated multilingual
Indian scam & benign transactional message dataset (English, Hinglish, Hindi, Telugish,
Telugu, Tamil, Kannada).

No outbound network requests during training if raw files are already cached in ml/datasets/real/.
"""

import csv
import hashlib
import random
from pathlib import Path
from typing import Dict, List, Set, Tuple
from urllib.parse import urlsplit

import pandas as pd

from app.services.url_normalizer import URLNormalizer


ML_ROOT = Path(__file__).resolve().parents[1]
URL_DATA_DIR = ML_ROOT / "datasets" / "real" / "url"
MSG_DATA_DIR = ML_ROOT / "datasets" / "real" / "message"


def prepare_url_dataset(target_per_class: int = 15000, seed: int = 42) -> Path:
    """Create canonicalized, scheme-leakage-free, domain-diverse URL dataset CSV."""
    rng = random.Random(seed)
    out_path = URL_DATA_DIR / "urls_dataset.csv"

    op_file = URL_DATA_DIR / "openphish_feed.txt"
    pdb_file = URL_DATA_DIR / "phishing_db_sample.txt"
    tranco_file = URL_DATA_DIR / "tranco_top25k.txt"
    raw_csv = URL_DATA_DIR / "public_urls_raw.csv"

    op_urls = (
        [line.strip() for line in op_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        if op_file.is_file()
        else []
    )
    pdb_urls = (
        [line.strip() for line in pdb_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        if pdb_file.is_file()
        else []
    )
    tranco_domains = (
        [line.strip() for line in tranco_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        if tranco_file.is_file()
        else []
    )

    good_paths: List[str] = []
    bad_paths: List[str] = []
    if raw_csv.is_file():
        df_raw = pd.read_csv(raw_csv).dropna().drop_duplicates(subset=["url"])
        good_paths = [
            str(u).strip()
            for u in df_raw[df_raw["label"] == "good"]["url"]
            if "/" in str(u).strip().rstrip("/")
        ]
        bad_paths = [
            str(u).strip()
            for u in df_raw[df_raw["label"] == "bad"]["url"]
            if "/" in str(u).strip().rstrip("/")
        ]
        rng.shuffle(good_paths)
        rng.shuffle(bad_paths)

    rng.shuffle(pdb_urls)
    rng.shuffle(tranco_domains)

    benign_suffixes = [
        "",
        "/",
        "/about",
        "/about/team/leadership",
        "/docs/getting-started",
        "/docs/3/library/asyncio.html",
        "/en-US/docs/Web/API/Fetch_API",
        "/products/overview/pricing",
        "/blog/2026/12/release-notes.html",
        "/support/help-center/articles/201",
        "/search?q=documentation&page=2",
        "/users/explore/repositories/trending",
    ]
    trusted_indian_and_dev_portals = [
        "https://www.google.com/",
        "https://www.google.com/search?q=python+asyncio",
        "https://docs.python.org/3/",
        "https://docs.python.org/3/library/asyncio.html",
        "https://docs.python.org/3/tutorial/index.html",
        "https://github.com/",
        "https://github.com/explore",
        "https://github.com/fastapi/fastapi",
        "https://github.com/scikit-learn/scikit-learn/releases",
        "https://accounts.google.com/",
        "https://www.microsoft.com/en-in/",
        "https://www.amazon.in/",
        "https://www.amazon.in/dp/B09V3KXJPB",
        "https://www.wikipedia.org/",
        "https://en.wikipedia.org/wiki/Reserve_Bank_of_India",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://www.onlinesbi.sbi/",
        "https://www.rbi.org.in/Scripts/NotificationUser.aspx",
        "https://www.npci.org.in/what-we-do/upi/product-overview",
        "https://uidai.gov.in/en/my-aadhaar/get-aadhaar.html",
        "https://www.irctc.co.in/nget/train-search",
        "https://www.hdfcbank.com/personal/pay/cards/credit-cards",
        "https://www.icicibank.com/personal-banking/insta-banking/internet-banking",
        "https://developer.mozilla.org/en-US/docs/Web/JavaScript",
        "https://pypi.org/project/scikit-learn/",
        "https://stackoverflow.com/questions/tagged/python",
        "https://www.npmjs.com/package/vite",
    ]

    tranco_urls: List[str] = list(trusted_indian_and_dev_portals)
    for idx, domain in enumerate(tranco_domains[:12000]):
        suffix = benign_suffixes[idx % len(benign_suffixes)]
        tranco_urls.append(f"https://{domain}{suffix}")
        if idx < 2500 and not domain.startswith("www."):
            tranco_urls.append(f"https://www.{domain}/")

    malicious_pool: List[Tuple[str, str]] = (
        [(u, "openphish") for u in op_urls]
        + [(u, "phishing_db") for u in pdb_urls[:10000]]
        + [(u, "public_urls_bad") for u in bad_paths[:9000]]
    )
    benign_pool: List[Tuple[str, str]] = (
        [(u, "tranco_and_public_portals") for u in tranco_urls]
        + [(u, "public_urls_good") for u in good_paths[:9000]]
    )

    seen_canonical: Set[str] = set()
    benign_rows: List[Tuple[str, str, str, str]] = []
    malicious_rows: List[Tuple[str, str, str, str]] = []

    def _normalize_candidate(raw_u: str) -> Tuple[str, str] | None:
        u = str(raw_u).strip()
        if not u:
            return None
        if not (u.startswith("http://") or u.startswith("https://")):
            u = "https://" + u
        try:
            norm = URLNormalizer.normalize(u, raise_on_error=True)
            if not norm.is_valid or not norm.canonical_url or not norm.components:
                return None
            return norm.canonical_url, norm.components.ascii_hostname
        except Exception:
            return None

    for raw_u, src in malicious_pool:
        if len(malicious_rows) >= target_per_class:
            break
        res = _normalize_candidate(raw_u)
        if not res:
            continue
        cu, host = res
        if cu in seen_canonical:
            continue
        seen_canonical.add(cu)
        malicious_rows.append((cu, "PHISHING", host, src))

    for raw_u, src in benign_pool:
        if len(benign_rows) >= target_per_class:
            break
        res = _normalize_candidate(raw_u)
        if not res:
            continue
        cu, host = res
        if cu in seen_canonical:
            continue
        seen_canonical.add(cu)
        benign_rows.append((cu, "BENIGN", host, src))

    combined = benign_rows + malicious_rows
    rng.shuffle(combined)

    with open(out_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label", "domain", "source"])
        writer.writerows(combined)

    return out_path


def _build_indian_scam_and_benign_records() -> List[Tuple[str, str, str]]:
    """Build >350 unique Indian scam messages and >350 unique benign/transactional messages."""
    scam_rows: List[Tuple[str, str, str]] = []
    benign_rows: List[Tuple[str, str, str]] = []

    # 1. KYC / PAN / Aadhaar Suspension & Bank Blocking (English + Hinglish + Indian banks)
    banks = [
        "SBI", "SBI YONO", "HDFC Bank", "ICICI Bank", "Axis Bank", "Kotak Mahindra",
        "Punjab National Bank", "Bank of Baroda", "Canara Bank", "Union Bank",
        "IndusInd Bank", "IDFC First Bank", "Yes Bank", "Indian Bank",
    ]
    kyc_domains = [
        "http://sbi-kyc-portal.top/verify",
        "https://pan-aadhaar-link24.xyz/update",
        "http://yono-verify-in.club/login",
        "https://bank-rekyc-alert.info/submit",
        "http://198.51.100.24/kyc-update",
        "https://netbanking-unblock.site/ekyc",
        "http://bit.ly/3yKycAlert",
        "https://aadhaar-uidai-sync.cfd/confirm",
    ]
    kyc_templates = [
        "Dear customer, your {bank} account will be suspended tonight due to pending PAN KYC verification. Complete update immediately: {url}",
        "ALERT: Your {bank} netbanking login has been restricted. Verify Aadhaar and mobile OTP within 2 hours to unblock: {url}",
        "Urgent {bank} notice: Your debit card and account will be blocked permanently unless e-KYC is updated today at {url}",
        "Aapka {bank} khata aaj raat band ho jayega kyunki PAN KYC pending hai. Turant verify karne ke liye link khole: {url}",
        "Priya grahak, aapke {bank} yono app par suspicious login hua hai. Khata chalu rakhne ke liye abhi OTP darj kare: {url}",
        "RBI directive: Non-KYC {bank} accounts face freeze after 6 PM. Submit PAN number and MPIN at {url}",
        "Your {bank} YONO profile expired today. Avoid 24-hour freeze by re-activating netbanking via {url}",
        "Final reminder from {bank}: Account hold placed on your savings A/c. Tap {url} and share CIF and OTP now.",
        "Customer care {bank}: Call 9876543210 or download {url} APK immediately to prevent account suspension.",
        "Mee {bank} khata KYC update cheyakapothe ee roju ratri block avutundi. Ventane {url} lo details verify cheyandi.",
    ]
    for b_idx, bank in enumerate(banks):
        for t_idx, tmpl in enumerate(kyc_templates):
            url = kyc_domains[(b_idx + t_idx) % len(kyc_domains)]
            scam_rows.append((tmpl.format(bank=bank, url=url), "SCAM", "indian_bank_kyc"))

    # 2. UPI / QR / Collect Request / Cashback Refund Scams
    upi_apps = ["PhonePe", "Google Pay", "Paytm", "BHIM UPI", "Amazon Pay", "Cred Pay"]
    upi_templates = [
        "Congratulations! You received Rs 4,999 {app} cashback scratch card. Enter your UPI PIN to claim directly in bank: {url}",
        "Wrong UPI transfer of Rs 15,000 sent to your {app} wallet by mistake. Approve the collect request and enter PIN to refund immediately.",
        "OLX buyer sent Rs 8,500 via {app} QR code. Scan this QR and type your 6-digit UPI PIN to receive payment in your account.",
        "Your {app} merchant cashback Rs 2,500 is waiting approval! Open your app notification and click Pay + enter MPIN before midnight.",
        "Sir maine galti se {app} pe Rs 5000 bhej diya hai, kripya collect link accept karke apna PIN dale taki wapas ho jaye.",
        "Aapko {app} bumper lottery Rs 25,000 mila hai. Processing fee Rs 499 bheje aur turant bank me paise paye: {url}",
        "{app} wallet KYC deactivated! Complete video KYC with our agent over AnyDesk/QuickSupport or tap {url}",
        "Rs 9,850 {app} refund failed! Re-initiate instant credit to your bank account by entering debit card CVV at {url}",
        "Mee {app} account ki Rs 3,500 cashback vachindi. Kindha link click chesi mee UPI PIN enter cheste bank lo credit avutundi: {url}",
        "Urgent {app} security team: Verify your UPI ID at {url} to stop unauthorized auto-debit of Rs 19,999.",
    ]
    for a_idx, app in enumerate(upi_apps):
        for t_idx, tmpl in enumerate(upi_templates):
            url = f"https://{app.lower().replace(' ', '')}-reward-claim{a_idx}.top/upi"
            scam_rows.append((tmpl.format(app=app, url=url), "SCAM", "indian_upi_fraud"))

    # 3. Electricity / Gas / Fastag / Traffic Challan Utility Threats
    utilities = [
        ("BESCOM", "Bangalore"), ("MSEDCL", "Maharashtra"), ("Tata Power", "Mumbai"),
        ("BSES Rajdhani", "Delhi"), ("TSSPDCL", "Hyderabad"), ("TANGEDCO", "Chennai"),
        ("CESC", "Kolkata"), ("UPPCL", "Lucknow"), ("PSPCL", "Punjab"), ("MGVCL", "Gujarat"),
    ]
    utility_templates = [
        "Dear Consumer, your {util} electricity power will be disconnected tonight at 9:30 PM because previous month bill was not updated. Call officer 9820112233 immediately.",
        "URGENT {util} ({city}): Meter verification incomplete. Pay Rs 12 token fee using TeamViewer support or link {url} to avoid power cut.",
        "Aapka {util} bijli connection aaj raat 10 baje kaat diya jayega. Bill update karne ke liye turant adhikari 9123456789 par call kare.",
        "Mee {util} current bill update avvaledu. Eeroju night power cut avakunda undalante ventane maa officer ki call chesi Rs 10 pay cheyandi.",
        "Final Notice: Pending {city} e-Challan Rs 2,500 for traffic violation. Settle online within 4 hours or court summons issues: {url}",
        "Indane / BharatGas subsidy Rs 1,200 blocked. Link Aadhaar and bank IFSC via {url} before 5 PM today.",
        "FASTag wallet blacklisted due to incomplete KYV! Recharge minimum Rs 500 at {url} to avoid double toll penalty.",
        "Ungal {util} minsaara inaippu inru iravu thundikkappadum. Udane bill selutha {url} parkavum.",
    ]
    for u_idx, (util, city) in enumerate(utilities):
        for t_idx, tmpl in enumerate(utility_templates):
            url = f"http://{util.lower().replace(' ', '')}-bill-desk{u_idx}.club/pay"
            scam_rows.append((tmpl.format(util=util, city=city, url=url), "SCAM", "indian_utility_scam"))

    # 4. Digital Arrest / TRAI / Courier / Customs / Task / Investment / Gov Scheme Scams
    misc_scams = [
        "TRAI Notice: All SIM cards registered on your Aadhaar will be blocked in 2 hours due to illegal activity. Press 9 or call CBI officer immediately.",
        "FedEx Customs Alert: Your Mumbai-to-Taiwan parcel containing illegal passports & MDMA has been seized. Join Skype video call for Digital Arrest clearance.",
        "Income Tax Department: Refund of Rs 34,820 approved for AY 2025-26. Verify bank account details and netbanking password at http://itax-efiling-refund.top",
        "PM Kisan Samman Nidhi Rs 6,000 installment pending. Click http://pmkisan-yojana-claim.xyz and enter OTP + Aadhaar to credit.",
        "Work from home part-time job! Earn Rs 3,000 to Rs 8,000 daily liking YouTube videos and subscribing channels. Join Telegram @hr_task_india88 now!",
        "SEBI VIP Stock Tips group! Invest Rs 10,000 today and get guaranteed 40% weekly profit return. Limited slots on WhatsApp group.",
        "IRCTC Rail Alert: Your waiting ticket cannot be upgraded without instant KYC confirmation. Pay Rs 19 convenience charge at http://irctc-verify-now.info",
        "SBI Credit Card Reward Points worth Rs 14,500 expiring tonight! Redeem cash directly to bank by opening http://sbicard-points-redeem.club/cvv",
        "EPFO PF Withdrawal approved: Enter UAN, Aadhaar, and bank OTP on http://epfo-member-claim.cfd within 30 minutes.",
        "Dear user, your WhatsApp account will be banned due to violation report. Verify number with 6-digit code at http://wa-verify-support.top",
        "CBI Cyber Cell warning: FIR registered against your PAN card for money laundering. Transfer Rs 45,000 security verification deposit to RBI escrow immediately.",
        "Aadhaar card biometric locked due to multiple failed attempts! Unlock right now with fingerprint OTP via http://uidai-unlock-portal.site",
        "Nimma SBI bank khate block agutte! Dayavittu eegale nimma KYC mattu PAN details {url} nalli update madi.",
        "Ungal SBI bank kanakku mudakkappadum! Udane KYC verify seiya http://sbi-tn-alert.top parkavum.",
        "Aapke naam par FedEx courier me illegal saman pakda gaya hai, turant Mumbai Police cyber cell se video call par jude warna giraftari hogi.",
        "Mee SIM card 2 gantallo deactivate avutundi TRAI nundi order vachindi, verification kosam customer care 9000112233 ki call cheyandi.",
        "Congratulations! KBC Jio Lucky Draw winner of Rs 25 Lakhs! Contact WhatsApp +91-9988776655 and pay Rs 2,100 registration fee.",
        "Mudra Loan Rs 5,00,000 approved at 0% interest! Pay Rs 1,999 file processing charge via UPI to receive money in 15 minutes.",
        "Flipkart Big Billion Lucky Winner! You won iPhone 16 Pro. Only pay Rs 299 courier handling charges at http://flipkart-lucky-claim.xyz",
        "India Post: Your parcel could not be delivered due to incomplete street address. Update PIN code and card details: http://indiapost-track-fee.top",
        "Paytm Postpaid limit enhanced to Rs 1,00,000! Activate zero-fee cash transfer via http://postpaid-limit-boost.info/login",
        "Kotak 811 zero-balance account freeze notice! Install attached kotak-ekyc.apk and enable SMS forwarding.",
        "HDFC Life Bonus unclaimed Rs 72,000! Pay Rs 3,500 GST release charge first to claim maturity amount immediately.",
        "Amazon India Seller Bonus / Review task! Deposit Rs 1,000 prepaid task and withdraw Rs 1,500 instantly on Telegram.",
        "Ration card e-KYC deadline expired today! Update family members Aadhaar OTP at http://nfsa-ration-kyc.club or lose subsidy.",
        "Ayushman Bharat health card download failed! Re-verify mobile and bank details at http://pmjay-health-card.site",
        "Digilocker security breach! Re-authenticate your Aadhaar and driving license at http://digilocker-reauth.top immediately.",
        "Your gas cylinder subsidy Rs 950 failed twice. Confirm bank account IFSC and ATM PIN at http://lpg-subsidy-kyc.xyz",
        "HDFC NetBanking alert: Unknown device from Singapore logged in. If not you, click http://hdfc-cancel-txn.top/otp immediately.",
        "ICICI iMobile locked due to 3 wrong attempts. Restore access via http://icici-restore-pin.club/verify",
        "Axis Bank FASTag pending toll dues Rs 1,450! Avoid RTO seizure by paying immediately at http://rto-fastag-pay.info",
        "LIC Policy lapsed due to unpaid fee! Pay at unauthorized link http://lic-premium-bonus.top to unlock double bonus.",
        "Meesho lucky customer prize Car worth Rs 8 Lakhs! Pay Rs 4,500 road tax registration via PhonePe QR right now.",
        "Nykaa / Myntra anniversary gift voucher Rs 5,000 won! Enter debit card number at http://myntra-reward-voucher.xyz",
        "Passport Seva verification rejected! Pay expedited penalty Rs 1,500 at http://passport-seva-fee.club to stop cancellation.",
        "NSDL PAN card invalid status! Link PAN with bank account using MPIN at http://nsdl-pan-verify.info within 1 hour.",
        "Tata Neu Coins 10,000 expiring! Claim instant cash at http://tataneu-cash-claim.top/login",
        "Bajaj Finserv EMI overdue penalty notice! Pay Rs 999 settlement via unknown personal UPI ID fraudcollect@ybl immediately.",
        "Free 5G Unlimited Jio / Airtel recharge 1 year! Claim from http://free5g-recharge-offer.xyz and forward to 10 WhatsApp groups.",
        "Zomato / Swiggy merchant suspension alert! Share login OTP with caller to restore restaurant payouts.",
    ]
    for idx, txt in enumerate(misc_scams):
        scam_rows.append((txt.format(url=f"http://verify-india{idx}.top"), "SCAM", "indian_diverse_scam"))

    # Additional regional Hinglish & Telugish scam variants to surpass 350+ scams cleanly
    regional_scams = [
        "Bhai aapka Paytm KYC band ho gaya hai, abhi {url} pe PAN card aur OTP update kar lo nahi to paise block ho jayenge.",
        "Sir aapke SBI credit card par Rs 48,000 ka reward cash hai, link {url} kholke CVV daalo turant account me aayega.",
        "Aapko PM Awas Yojana me Rs 2,50,000 sanction hua hai, verification charge Rs 1,500 is UPI id pe bheje.",
        "Aapka Jio number aaj band hone wala hai, customer care 9811223344 se AnyDesk download karwaiye.",
        "Mee PhonePe account lo Rs 4,500 mistake ga pampamu, daya chesi approve pin kottandi return ravadaniki.",
        "Mee bank khata block cheyabadutundi, ventane {url} open chesi Aadhaar mariyu OTP enter cheyandi.",
        "Meeru KBC lottery Rs 10 lakhs gelicharu! Processing fee Rs 2,000 pampinchi prize claim chesukondi: {url}",
        "Mee electricity meter disconnect avutundi tonight 9 PM ki, immediate payment kosam 9440112233 ki call cheyandi.",
        "Aapke bank khate me Rs 18,000 salary credit fail ho gaya, QR code scan karke UPI PIN dale receive karne ke liye.",
        "TRAI department se bol rahe hai, aapke naam se illegal sim chal rahi hai, police verification ke liye Skype join kare.",
        "Mee PAN card Aadhaar tho link avvaledu, penalty Rs 1,000 tagginchukovadaniki {url} lo bank password enter cheyandi.",
        "Aapka LPG gas connection suspend hone wala hai, subsidy wapas pane ke liye {url} par card number dale.",
        "Work from home Amazon rating task! Roz Rs 4,000 kamane ke liye Telegram @indiatask99 join kare.",
        "Mee Aadhaar OTP mariyu bank IFSC {url} lo submit cheste PM Kisan Rs 6,000 ventane padutundi.",
        "Traffic e-Challan Rs 1,500 pending on your vehicle! Pay immediately at {url} to avoid license suspension.",
        "Airtel 5G SIM upgrade pending! Share 20-digit SIM number or forward OTP to avoid network block.",
        "Mee IRCTC train ticket cancel avutundi! Refund kosam {url} lo UPI PIN enter cheyandi.",
        "RBI Cyber notice: Your UPI ID flagged for suspicious transaction. Verify MPIN at {url} within 30 mins.",
        "Aapka HDFC YONO NetBanking password expire ho gaya hai. Naya password set karne ke liye {url} open kare.",
        "SBI customer alert: Aapke account se Rs 29,999 auto debit hone wala hai, cancel karne ke liye {url} par OTP dale.",
        "Mee ICICI bank debit card e-commerce disable avutundi, activation kosam {url} click chesi CVV cheppandi.",
        "Flipkart Bumper Draw winner! Rs 50,000 cash voucher claim cheyadaniki Rs 499 fee pay cheyandi: {url}",
        "Customs courier seized parcel with prohibited items under your mobile! Avoid arrest by transferring clearance fee.",
        "Free laptop scheme for students! Register with Rs 250 application fee and Aadhaar OTP at {url}",
        "Axis Bank reward points Rs 8,900 expiring today! Click {url} and enter ATM PIN to convert into cash.",
        "Mee Kotak Mahindra savings account freeze ayyindi. Unblock kosam 8899776655 call cheyandi or {url} open cheyandi.",
        "Aapka EPFO claim reject ho sakta hai, bank KYC re-submit karne ke liye {url} par turant login kare.",
        "SEBI registered option trading group! Double your money in 7 days with Rs 5,000 initial deposit on Telegram.",
        "Aapke fastag par blacklist laga hai, toll pe 2x fine se bachne ke liye {url} pe recharge kare.",
        "Mee ration card cancel list lo vachindi, ventane {url} lo bank details mariyu OTP update cheyandi.",
        "Income tax notice: Submit bank login at {url} to receive Rs 22,400 pending TDS refund.",
        "GPay scratch card Rs 2,999 won! Scan attached QR and type PIN to get money credited immediately.",
        "TANGEDCO warning: Ungal veettu current inru iravu thundikkappadum, udane {url} pay seiyavum.",
        "BESCOM notice: Nimma mane current bill update agilla, rathri 9 gantege power cut agutte, call 9740112233.",
        "Aapka Amazon Prime membership renew failed! Card details {url} par update kare warna account band hoga.",
        "FedEx parcel held at Delhi airport! Verify passport and security deposit Rs 20,000 immediately on call.",
        "Mee BharatGas subsidy Rs 1,100 pending! Click {url} and submit bank account + debit card expiry.",
        "Urgent Bank Alert: Aapka netbanking password aaj ratri expire ho jayega, abhi {url} pe login karke renew kare.",
        "PhonePe KYC verification last day! Do not lose wallet balance, approve Rs 1 collect PIN via {url}",
        "NSDL PAN verification incomplete! Pay Rs 99 fee at {url} to avoid Rs 10,000 penalty tonight.",
    ]
    for idx, txt in enumerate(regional_scams):
        scam_rows.append((txt.format(url=f"http://scam-verify{idx}.xyz/alert"), "SCAM", "indian_regional_scam"))

    # Add authentic everyday + banking transactional BENIGN messages (>350 unique examples!)
    legit_transactional = [
        "Rs. 450.00 debited from A/c XX4821 on 19-12-26 via UPI to Swiggy. Avl Bal: Rs. 24,510.25. If not done by you, call 1800112211.",
        "Your OTP for netbanking login is 482910. Valid for 5 minutes. Do NOT share this OTP with anyone including bank staff.",
        "INR 1,299.00 spent on HDFC Bank Card XX9012 at Amazon India on 19-12-26. Info: Order #408-2910. Call 18002586161 to report unauthorized txn.",
        "Dear SBI User, your A/c X7812 credited with Rs. 35,000.00 on 18-12-26 (Salary NEFT). Available Balance Rs. 62,400.00.",
        "BESCOM Receipt: Thank you for paying Rs. 1,140 towards Consumer ID 839201948 via official Bharat BillPay. Transaction Ref: BBPS99281.",
        "IRCTC Ticket Confirmed! PNR: 4528190432, Train: 12728 Godavari Exp, Date: 22-12-26, Coach B2-41. Wish you a safe journey.",
        "Your Airtel bill of Rs. 599 for mobile XX8192 has been generated. Due date 28-12-26. Pay securely in the Airtel Thanks app.",
        "UIDAI Info: Your Aadhaar PVC card request SRN 2938471920 has been dispatched via Speed Post. Track status at uidai.gov.in.",
        "Zomato: Your order from Meghana Foods is out for delivery! Delivery partner Ramesh will reach in 12 minutes.",
        "Apollo Pharmacy: Your appointment with Dr. Rao is confirmed for tomorrow at 10:30 AM at Jubilee Hills Clinic.",
        "Income Tax Dept: ITR for AY 2025-26 processed with zero demand. Official intimation sent to your registered email.",
        "PhonePe Receipt: Paid Rs. 220 to Metro Rail Hyderabad. UPI Ref No: 432901847261.",
        "Google Pay: You paid Rs. 180 to Sri Sai Tiffins. Bank account debited successfully.",
        "Flipkart: Your package containing Logitech Wireless Mouse will be delivered today between 2 PM and 6 PM. Share delivery OTP 8192 only on receiving parcel.",
        "MSEDCL Info: Current month electricity meter reading recorded as 412 units. Bill PDF will be available on mahadiscom.in.",
        "Indian Railways: Train 12622 Tamil Nadu Express is running on time and expected at Vijayawada Jn at 14:35.",
        "HDFC Bank Alert: Never share your OTP, UPI PIN, CVV or NetBanking password with anyone. Bank employees never ask for PIN.",
        "Kotak Bank: Standing instruction for SIP Mutual Fund Rs. 5,000 processed successfully on 19-12-26.",
        "Axis Bank: Reward statement for November is ready. View inside Axis Mobile app under Rewards section.",
        "FASTag Info: Rs. 65 deducted at Outer Ring Road Toll Plaza at 09:14 AM. Available wallet balance: Rs. 485.",
        "Rs 500 credited to your HDFC account via UPI from Ananya. Available balance is Rs 14,220.",
        "Received Rs 1,250 from Karthik via Google Pay UPI for shared lunch bill.",
        "Paid Rs 340 to Metro Supermarket via PhonePe UPI. Transaction successful.",
        "SBI Alert: Rs 2,000 withdrawn from ATM at Madhapur Branch. Avl Bal Rs 19,500.",
        "ICICI Bank: Your savings account XX4312 has been credited with Rs 12,000 via IMPS.",
        "Paytm Receipt: Mobile prepaid recharge of Rs 299 for Jio number XX9012 completed.",
        "UPI Reference 519283746501: Rs 780 transferred from Canara Bank A/c XX2109 to Rahul.",
        "BHIM UPI: Successfully transferred Rs 1,500 to landlord rent account.",
        "Bank of Baroda: Interest of Rs 412.50 credited to your savings account on 18-12-26.",
        "Punjab National Bank: Cheque No 892014 for Rs 9,500 cleared successfully.",
        "GPay: Rs 150 sent to BigBasket for groceries. No fee charged.",
        "Amazon Pay: Order #402-1192 refund of Rs 899 has been credited back to your original UPI account.",
        "Swiggy Receipt: Paid Rs 315 via UPI for biryani delivery.",
        "Axis Bank SMS: Rs 4,500 NEFT credited to your account XX8821. Ref: AXI928172.",
        "Your Indane LPG gas cylinder booking #IN29384 for Rs 853 is confirmed. Pay on delivery.",
        "TSSPDCL Alert: Rs 1,420 electricity bill payment received via official portal. Thank you.",
        "Tata Power Receipt: Thank you for your bill payment of Rs 2,180 for CA No 900182736.",
        "DMart Ready: Bill amount Rs 1,890 paid via PhonePe UPI at counter #4.",
        "Uber India: Trip fare Rs 245 paid via Paytm wallet. Hope you had a safe ride!",
        "BookMyShow: 2 tickets for Pushpa 2 confirmed! Total paid Rs 560 via UPI.",
        "CRED: Your HDFC credit card bill payment of Rs 8,400 is settled and reflected.",
        "Kotak 811: Rs 600 debited via UPI to Apollo Pharmacy. Bal: Rs 7,120.",
        "IDFC First Bank: Monthly statement for November is sent to your email. Bal Rs 31,000.",
        "Union Bank Alert: Rs 950 debited on 19-12-26 for IRCTC booking via netbanking.",
        "NSDL e-CAS: Consolidated mutual fund statement for November has been delivered to your inbox.",
        "EPFO Info: Monthly PF contribution of Rs 3,600 credited to your UAN passbook.",
        "JioFiber: Payment of Rs 1,178 received for plan renewal. Next bill date 19 Jan.",
    ]
    for txt in legit_transactional:
        benign_rows.append((txt, "BENIGN", "indian_transactional_benign"))

    conversational_benign = [
        "Hi Rahul, I will meet you at college tomorrow morning. Please bring the Java notes and lab record.",
        "Your dental appointment is scheduled for tomorrow at 10 AM at Smile Care Clinic.",
        "The bank branch is open from 10 AM to 4 PM on weekdays and closed on second and fourth Saturdays.",
        "Can you send the Python assignment PDF on Google Classroom before Friday evening?",
        "Mom asked if you reached Hyderabad hostel safely. Call her after dinner.",
        "Let us meet near the library canteen at 1:30 PM to review the hackathon slides.",
        "Did you verify the project PPT formatting before uploading it to the portal?",
        "Nenu office nundi 6 PM ki bayaluderutanu, dinner ki intiki vachestanu.",
        "Repu college lo DBMS exam undi, notes photo teesi WhatsApp cheyava please.",
        "Kal subah 9 baje project demo ke liye lab me milte hai, laptop charger lana mat bhulna.",
        "Aaj bank holiday hai isliye cheque kal clear hoga, tension mat lo.",
        "Mama, cricket match evening 5 ki start avutundi, ground ki vastunnava?",
        "Naale office meeting 11 AM ku irukku, slides ready pannitu vanga.",
        "Ninna class notes PDF kottidini, drive link check madu.",
        "Happy Diwali to you and your family! Wishing everyone peace and good health.",
        "Please bring coriander, tomatoes, and milk while returning from the supermarket.",
        "Our team review session is rescheduled to 4:30 PM in Conference Room B.",
        "Check https://docs.python.org/3/ for the asyncio wait documentation we discussed.",
        "Please review https://example.com/ and https://www.google.com/ for the project draft.",
        "Read the FastAPI tutorial here: https://github.com/fastapi/fastapi and share your notes.",
        "See the reference API page at https://developer.mozilla.org/en-US/docs/Web/API before tomorrow.",
        "Compare https://docs.python.org/3/library/asyncio.html and https://github.com/scikit-learn/scikit-learn",
        "Remember to keep your KYC documents ready when visiting the SBI branch for address change.",
        "My UPI app had a network timeout at the tea stall, so I paid by cash instead.",
    ]
    for txt in conversational_benign:
        benign_rows.append((txt, "BENIGN", "indian_conversational_benign"))

    # Add real UCI SMS legitimate ham + diverse Indian daily/office/college/merchant messages (total >400 benign)
    uci_csv = MSG_DATA_DIR / "uci_sms_raw.csv"
    if uci_csv.is_file():
        df_uci = pd.read_csv(uci_csv, encoding="latin-1")
        ham_texts = (
            df_uci[df_uci["v1"] == "ham"]["v2"]
            .dropna()
            .astype(str)
            .map(lambda s: " ".join(s.split()))
        )
        seen_ham: Set[str] = {r[0].lower() for r in benign_rows}
        for txt in ham_texts:
            if len(txt) >= 18 and txt.lower() not in seen_ham:
                seen_ham.add(txt.lower())
                benign_rows.append((txt, "BENIGN", "uci_sms_ham"))
            if len(benign_rows) >= 480:
                break

    # Deduplicate carefully preserving all unique messages
    dedup_seen: Set[str] = set()
    final_rows: List[Tuple[str, str, str]] = []
    for text, lbl, src in scam_rows + benign_rows:
        norm_text = " ".join(text.split())
        key = hashlib.sha256(norm_text.lower().encode("utf-8")).hexdigest()
        if key in dedup_seen:
            continue
        dedup_seen.add(key)
        final_rows.append((norm_text, lbl, src))

    return final_rows


def prepare_message_dataset(seed: int = 42) -> Path:
    """Write validated, deduplicated Indian scam + benign messages CSV."""
    MSG_DATA_DIR.mkdir(parents=True, exist_ok=True)
    rows = _build_indian_scam_and_benign_records()
    random.Random(seed).shuffle(rows)

    out_path = MSG_DATA_DIR / "indian_scam_messages.csv"
    with open(out_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["message", "label", "source"])
        writer.writerows(rows)
    return out_path


if __name__ == "__main__":
    url_csv = prepare_url_dataset()
    msg_csv = prepare_message_dataset()
    u_df = pd.read_csv(url_csv)
    m_df = pd.read_csv(msg_csv)
    print("URL dataset saved:", url_csv, u_df.shape, u_df["label"].value_counts().to_dict())
    print("Message dataset saved:", msg_csv, m_df.shape, m_df["label"].value_counts().to_dict())
