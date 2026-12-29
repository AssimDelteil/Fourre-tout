import json
from datetime import datetime, timedelta
from urllib.parse import quote

# Constantes (les numéros de type peuvent différer entre préprod et prod)
TYPE_SOURCE_IP = "1"       # IP Address (la source est filtrée plus bas)
TYPE_WAF_TUNNEL = "1164"   # WAF Tunnel Name
BASE_URL = "https://<BASE_DASHBOARD_URL>?params="

# 1. Artefacts ("%" par défaut)
res = playbook.functions.results.inc_artifacts
ip = "%"
tunnel = "%"
for a in res.get("data") or []:
    type_art = str(a.get("type"))
        if type_art == TYPE_WAF_TUNNEL:
                tunnel = a.get("value")
                    elif type_art == TYPE_SOURCE_IP:
                            props = a.get("properties") or []
                                    champ_ip = a.get("ip") or {}
                                            if champ_ip.get("source") or any(
                                                            p.get("name") == "source" and str(p.get("value")).lower() == "true"
                                                                            for p in props):
                                                                                        ip = a.get("value")

                                                                                        # 2. Timerange : création -/+ 30 min, heure de Paris
                                                                                        def heure_paris(ms):
                                                                                            utc = datetime(1970, 1, 1) + timedelta(milliseconds=ms)
                                                                                                def dernier_dimanche(mois):
                                                                                                        d = datetime(utc.year, mois, 31, 1)
                                                                                                                return d - timedelta(days=(d.weekday() + 1) % 7)
                                                                                                                    ete = dernier_dimanche(3) <= utc < dernier_dimanche(10)
                                                                                                                        local = utc + timedelta(hours=2 if ete else 1)
                                                                                                                            return local.strftime("%Y-%m-%d %H:%M")

                                                                                                                            marge = 30 * 60 * 1000
                                                                                                                            timerange = "START '{}' STOP '{}'".format(
                                                                                                                                heure_paris(incident.create_date - marge),
                                                                                                                                    heure_paris(incident.create_date + marge))

                                                                                                                                    # 3. Construction de params
                                                                                                                                    def param(pid, nom, valeur):
                                                                                                                                        return {"id": pid, "name": nom, "value": valeur, "origin": "session"}

                                                                                                                                        params = {
                                                                                                                                            "source_ip": param("2275054", "source_ip", ip),
                                                                                                                                                "tunnel": param("2275584", "tunnel", tunnel),
                                                                                                                                                    "user_agent": param("2275583", "user_agent", "%"),
                                                                                                                                                        "http_method": param("2277503", "http_method", "%"),
                                                                                                                                                            "uri_path": param("2276207", "uri_path", "%"),
                                                                                                                                                                "uri_query": param("2291592", "uri_query", "%"),
                                                                                                                                                                    "mode": param("2283122", "mode", "%"),
                                                                                                                                                                        "timerange_aql_block": param("2275372", "timerange_AQL_block", timerange),
                                                                                                                                                                            "bucket_sec": param("2284003", "bucket_sec", "60"),
                                                                                                                                                                            }

                                                                                                                                                                            # 4. Encodage URL
                                                                                                                                                                            url = BASE_URL + quote(json.dumps(params, separators=(",", ":")), safe="")

                                                                                                                                                                            # 5. Note
                                                                                                                                                                            def html(v):
                                                                                                                                                                                return v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

                                                                                                                                                                                incident.addNote(helper.createRichText(
                                                                                                                                                                                    '<a href="{}" target="_blank">Dashboard d\'investigation WAF</a>'
                                                                                                                                                                                        '<br>IP : {}<br>Tunnel : {}<br>{}'.format(
                                                                                                                                                                                                html(url), html(ip), html(tunnel), html(timerange))))