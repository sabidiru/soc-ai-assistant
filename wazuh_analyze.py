import requests, os, getpass, urllib3
from rag import analyser
urllib3.disable_warnings()

INDEXER = "https://10.10.20.10:9200"
USER    = "admin"
PASSWORD = os.environ.get("WAZUH_INDEXER_PW") or getpass.getpass("Mot de passe admin indexer : ")

def get_alerts(min_level=7, size=3):
    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"range": {"rule.level": {"gte": min_level}}}
    }
    r = requests.get(f"{INDEXER}/wazuh-alerts-*/_search",
                     json=query, auth=(USER, PASSWORD), verify=False, timeout=30)
    r.raise_for_status()
    return [h["_source"] for h in r.json()["hits"]["hits"]]

if __name__ == "__main__":
    alertes = get_alerts(min_level=8, size=3)
    print(f"\n{len(alertes)} alerte(s) recuperee(s) depuis Wazuh.\n")
    for i, a in enumerate(alertes, 1):
        print("="*60)
        print(f"ALERTE {i} : {a.get('rule',{}).get('description','?')}")
        print(f"Agent : {a.get('agent',{}).get('name','?')} | Niveau : {a.get('rule',{}).get('level','?')}")
        print("-"*60)
        print(analyser(a))
        print()