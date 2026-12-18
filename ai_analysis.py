import json
import glob #file finder tool
import os
import requests
from groq import Groq #https://console.groq.com/docs
from dotenv import load_dotenv

#testing SQL -> admin' OR '1'='1' --
#run pip install groq

#Connecting to the AI
load_dotenv("env/.env")  # load secrets (GROQ_API_KEY) from env/.env
client = Groq(api_key=os.getenv("GROQ_API_KEY", ""))  # key from env/.env, not hardcoded

#Getting Logs https://jsonlines.org/ 
#https://csrc.nist.gov/publications/detail/sp/800-92/final
log_files = glob.glob("logs/*.log") #Glob https://docs.python.org/3/library/glob.html
#makes list of files that end with .log from logs/ folder
latest_log = max(log_files, key=os.path.getctime)
#pick out newest log based on creation time
with open(latest_log, "r") as f:
#Read only
    logs = f.read().splitlines()
    #Apparently splitlines removes hidden characters and makes it cleaner for loading in json

print(f"Reading log: {os.path.basename(latest_log)}")
#to show which log is being read

# https://datatracker.ietf.org/doc/html/rfc7230
#https://developer.mozilla.org/en-US/docs/Web/HTTP/Overview

for line in logs: #loop through the whole log file line by line
    entry = json.loads(line) #converts raw text into python dictionary
    req = entry["req"] #Extracts Req from the http request
    url = req["url"] # target url
    data = req["data"] #input

    if not data:
        continue

    print(f"\nTarget: {url}")
    print(f"Payload: {data}")
    #Show what was taken from the logs to be read

# https://owasp.org/www-project-top-ten/
# https://cwe.mitre.org/
    prompt = f""" 
    Analyse this web attack from my honeypot:
    URL: {url}
    Data: {data}
    Respond in JSON format:
    {{"attack_type": "string", "cve_id": "string", "severity": "string", "remediation", "string"}}
    """
    #triple quotations is how you specify which part goes into AI

    # https://console.groq.com/docs/text-chat#json-mode
    response = client.chat.completions.create(
        model="openai/gpt-oss-20b",
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"}
    ) #Change if can find faster/less token consuming model. Prefer not to change to another genai cus its annoying

    ai_text = response.choices[0].message.content.replace("```json", "").replace("```", "").strip()
    #Get the generated response and remove markups it might add
    ai = json.loads(ai_text)
    #Convert output into python dictionary
    cve_id = ai.get("cve_id")
    #Obtain the CVE ID
    
    print(f"Attack Type : {ai.get('attack_type')}")
    #Print the attack name for reference
    print(f"Severity : {ai.get('severity')}")
    #Prints the severity level
    print(f"How to Fix : {ai.get('remediation')}")
    #AIs reccommended fix

    #Checking NVD Database
    if cve_id and cve_id.startswith("CVE-"):
        try:
            url = f"https://services.nvd.nist.gov/rest/json/cvss/2.0?cveId={cve_id}"
            res = requests.get(url, timeout=10).json()
            score = res["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"]
            print(f"NVD Score : {cve_id} (Score: {score}/10)")
        except Exception:
            pass

    print("-" * 40)



