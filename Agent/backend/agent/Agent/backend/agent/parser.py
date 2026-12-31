import email.utils
from email.parser import BytesParser
from email import policy
from bs4 import BeautifulSoup
import re
from urllib.parse import urlparse
from email.utils import parseaddr
from  state import Evidence, EmailInput
import base64
import binascii
#https://stackoverflow.com/questions/8571501/how-to-check-whether-a-string-is-base64-encoded-or-not 
B64_PATTERN = re.compile(r'^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)?$')
B64_ALPHABET = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZ'
                       'abcdefghijklmnopqrstuvwxyz'
                       '0123456789+/=')


def isBase64(s: str, min_len: int = 200) -> bool: 
    if not isinstance(s, str) or not s:
        return False
    #remove all whitespace 
    normalized = ''.join(s.split())
    if len(normalized) < min_len:
        return False
    #filter to b64 alphabet only
    filtered = ''.join(c for c in normalized if c in 
                       B64_ALPHABET)
    if not filtered: 
        return False
    if len(filtered) < 0.95 * len(normalized): 
        return False
    filtered += '=' * (-len(filtered) % 4)
    return bool(B64_PATTERN.match(filtered))

def _decode_base64(text: str) -> str:
    normalized = ''.join(text.split())
    filtered = ''.join(c for c in normalized if c in B64_ALPHABET)
    filtered += '=' * (-len(filtered)%4)
    return base64.b64decode(filtered).decode('utf-8', 'replace')

def _peel_base64(text: str, max_layers: int = 3) -> str:
    for i in range(max_layers): 
        if not isBase64(text): 
            break
        try: 
            decoded = _decode_base64(text)
        except Exception: 
            break
        sample = decoded[:500]
        if not sample: 
            break
        printable = sum(c.isprintable() or c.isspace() for c in sample)
        if printable / len(sample) < 0.9:
            break #decoder gave us garbage
        text = decoded
    return text 

def _extract_domain(email_addr: str | None) -> str | None: 
    """Extract domain from an email adress string."""
    if not email_addr: 
        return None
    _, addr = parseaddr(email_addr)
    if "@" in addr: 
        return addr.split("@")[1].lower()
    return None

def _extract_domains_from_urls(urls: list[str]) -> list[str]:
    """extract base domains from a list of URLs.
    Args: 
        urls: List of URL strings.
    Returns: 
        List of unique domain strings
    """
    domains = []
    for url in urls: 
        try: 
            import tldextract
            ext = tldextract.extract(url)
            domain = ext.registered_domain if ext.suffix else ext.domain
            if domain not in domains: 
                domains.append(domain)
        except Exception: 
            match = re.search(r'https?://([^/\s:]+)', url)
            if match:
                domain = match.group(1)
                if domain not in domains:
                    domains.append(domain)
    return domains

def parse_eml(filePath: str): 
    with open(filePath, 'rb') as file:
        msg = BytesParser(policy=policy.default).parse(file)

    from_header = msg.get('From')
    reply_to_header = msg.get('Reply-To')
    return_path_header = msg.get('Return-Path')


    html_part = msg.get_body(preferencelist=('html',))
    plain_part = msg.get_body(preferencelist=('plain',))

    urls = []
    href = []
    clean_text = ''

    #BeautifulSoup
    #https://www.hostinger.com/uk/tutorials/python-web-scraping/?utm_source=google&utm_medium=cpc&utm_id=18021487644&utm_campaign=Generic-Tutorials-DSA-t1|NT:Se|LO:UK&utm_term=&utm_content=728539285193&gad_source=1&gad_campaignid=18021487644&gclid=Cj0KCQiAk_DXBhCoARIsAHE-omM2nxEzBhgSquyeo_BbPRUCSV5pCxrag7kLr9imV1coM9t1INHC4OUaAnlLEALw_wcB 
    #https://stackoverflow.com/questions/1080411/retrieve-links-from-web-page-using-python-and-beautifulsoup
    if(html_part):
        #save all the urls as a dictionary
        content = _peel_base64(html_part.get_content())
        soup = BeautifulSoup(content, 'html.parser')
        
        for link in soup.find_all('a', href=True):
            href.append({'text': link.get_text(), 'url': link.get('href')})
        #remove certain tags that we are not interested in
        #for tag in soup.find_all(['script', 'style', 'head', 'meta']):
            #tag.decompose()

        clean_text = soup.get_text(separator='\n', strip=True)
        clean_text = re.sub(r'[A-Za-z0-9+/=]{200,}', '', clean_text)
    elif(plain_part):
        clean_text = _peel_base64(plain_part.get_content())
        clean_text = re.sub(r'[A-Za-z0-9+/=]{200,}', '', clean_text)
    #extract any url left
    clean_text = clean_text.replace('phishing@pot', '[REDACTED]')
    urls += re.findall(r"https?://[^\s<>\"')]+", clean_text)
    for h in href: 
        if(h.get("url")):
            urls.append(h["url"])
    unique_url = sorted(set(urls))
    
    domains = _extract_domains_from_urls(unique_url)
    url_domains = sorted(domains)

    email_input: EmailInput = {
        "sender_email": msg.get('From'),#from_header,  
        "subject": msg.get("Subject"),
        "body": msg.get_body(preferencelist=("html", "plain")).get_content(),
    }
    evidence: Evidence = {
        "sender_domain": _extract_domain(from_header),
        "reply_to": reply_to_header,
        "reply_to_domain": _extract_domain(reply_to_header), 
        "return_path_domain": _extract_domain(return_path_header),
        "header_mismatches": [], 
        "extracted_urls": unique_url,
        "extracted_domains": url_domains
    }
    return{"email": email_input, "evidence": evidence}
