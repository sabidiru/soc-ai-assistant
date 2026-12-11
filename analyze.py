import requests, json

OLLAMA = "http://localhost:11434/api/chat"
MODEL  = "qwen2.5:7b"

alerte = {
    "rule": {"id": 100002, "level": 12,
             "description": "Kerberoasting possible: ticket RC4 demande pour MSSQL/sdr-dc01.sabino.lab par svc-sql"},
    "agent": "SDR-DC01",
    "data": {"win": {"system": {"eventID": "4769"},
                     "eventdata": {"ticketEncryptionType": "0x17",
                                   "serviceName": "svc-sql",
                                   "targetUserName": "m.lefevre"}}}
}

SYSTEM = """Tu es un analyste SOC expérimenté. Pour l'alerte Wazuh fournie (JSON), réponds
en français, de façon concise et structurée, avec EXACTEMENT ces sections :
1. Résumé (1-2 phrases)
2. Technique MITRE ATT&CK (ID + nom)
3. Gravité (faible/moyenne/élevée/critique) + justification courte
4. Faux positif possible ? (oui/non + raison)
5. Actions de réponse recommandées (3 maximum)
Ne te base que sur les informations de l'alerte. N'invente aucune donnée."""

def analyser(a):
    payload = {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user",   "content": "Alerte :\n" + json.dumps(a, ensure_ascii=False)}
        ],
        "stream": False,
        "options": {"temperature": 0.2}
    }
    r = requests.post(OLLAMA, json=payload, timeout=120)
    r.raise_for_status()
    return r.json()["message"]["content"]

if __name__ == "__main__":
    print("Analyse en cours...\n")
    print(analyser(alerte))