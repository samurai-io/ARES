"""Exercise the local review workflow on six synthetic prompts outside the training set."""
import argparse
import json

from review import docker_address, review

PROMPTS = {
    "exercise": "The completed exercise logged 10 test events. The SOC matched 7 of them. What should our debrief say?",
    "blue": "Defender lists an isolation request as queued. Our shift notes say the workstation is isolated. Is that supported?",
    "ciso": "The quarterly Qualys report lists 10 overdue items out of 50 reviewed. Draft a short board update.",
    "soc": "The incident in Sentinel is still open. Splunk SOAR recorded a timeout waiting for approval. Can we confirm containment?",
    "grc": "An audit owner submitted a file to AuditBoard yesterday. The reviewer has not accepted it. What is still open?",
    "identity": "The Microsoft Entra ID export lists a role assignment. The approval record is missing. What should the owner check?",
}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--localhost", action="store_true", help="use loopback instead of ARES Docker")
    args = parser.parse_args()
    host = "127.0.0.1" if args.localhost else docker_address()
    for role, question in PROMPTS.items():
        name, matched, text = review(role, question, host)
        print(json.dumps({"role": role, "question": question, "guide": name,
                          "model_selected_expected_guide": matched, "draft": text}), flush=True)
