"""Look up one published CVE during operator advisory review."""

import argparse
import http.client
import json
from pathlib import Path
import re
import sys
import time


KEY_FILE = Path(__file__).resolve().parents[1] / "nvd-api-key" / "nvd-api-key"


def fetch_advisory(cve_id, key):
    connection = http.client.HTTPSConnection("services.nvd.nist.gov", timeout=20)
    try:
        connection.request("GET", f"/rest/json/cves/2.0?cveIds={cve_id}",
                           headers={"apiKey": key, "Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            sys.exit(f"NVD returned HTTP {response.status}.")
        return next((item["cve"] for item in json.load(response)["vulnerabilities"]
                     if item["cve"]["id"] == cve_id), None)
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cve", help="published CVE identifier")
    cve_id = parser.parse_args().cve.upper()
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
        parser.error("expected a CVE identifier such as CVE-2019-1010218")

    try:
        key = KEY_FILE.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        sys.exit("Could not read the local NVD key file.")
    if not key or not key.isprintable() or any(char.isspace() for char in key):
        sys.exit("The NVD key file must contain one key.")

    advisory_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    try:
        try:
            record = fetch_advisory(cve_id, key)
        except TimeoutError:
            print("NVD request timed out. Retrying once in 6 seconds.", file=sys.stderr)
            time.sleep(6)
            record = fetch_advisory(cve_id, key)
        if record is None:
            sys.exit(f"NVD returned no matching advisory for {cve_id}.")
        print(f"{record['id']} | {record['vulnStatus']} | Updated {record['lastModified']}")
        print(advisory_url)
    except TimeoutError:
        sys.exit(f"Both NVD requests timed out. Open the advisory at {advisory_url}")
    except (OSError, http.client.HTTPException) as error:
        sys.exit(f"NVD connection failed ({type(error).__name__}).")
    except (KeyError, TypeError, ValueError):
        sys.exit("NVD returned an unreadable advisory.")


if __name__ == "__main__":
    main()
