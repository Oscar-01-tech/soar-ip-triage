import requests
import json

def check_ip_reputation(ip_address: str) -> dict | None:
    """Looks up an IP address using a public threat intelligence API to get its background data."""
    print(f"[+] Initializing SOAR Triage for IP: {ip_address}")
    
    url = f"https://ip-api.com/json/{ip_address}?fields=status,message,country,org,as,proxy"
    
    try:
        # Sending the HTTP GET request to the API
        response = requests.get(url, timeout=5)
        
        # If the HTTP request returns a 200 OK
        if response.status_code == 200:
            # Parsing raw JSON text response into a Python dictionary
            data = response.json()
            
            # Checking if the API successfully found data for the IP
            if data.get("status") == "success":
                return data
            else:
                print(f"[-] API Error: {data.get('message')}")
                return None
        else:
            print(f"[-] HTTP Error: Received status code {response.status_code}")
            return None
            
    except requests.exceptions.RequestException as e:
        print(f"[-] Network connection failed: {e}")
        return None

def analyze_results(ip_data: dict | None) -> str:
    """Simulates basic SOAR playbook automation logic based on API results."""
    if not ip_data:
        return "CRITICAL: No data returned. Manual triage required."
    
    country = ip_data.get("country", "Unknown")
    isp = ip_data.get("org", "Unknown")
    is_proxy = ip_data.get("proxy", False)
    
    print("\n===== SOAR PLAYBOOK ANALYSIS =====")
    print(f"Origin Country: {country}")
    print(f"Hosting Provider/ISP: {isp}")
    print(f"VPN/Proxy/Tor Detected: {is_proxy}")
    print("====================================")
    
    # Simple automated decision-making engine (Playbook Logic)
    if is_proxy == True:
        return "ACTION REQUIRED: Block IP immediately. Connection originating from a masked proxy/VPN/Tor node."
    elif country not in ["United States", "Canada"]:
        return f"ACTION REQUIRED: Flag for Review. Anomalous geolocated traffic from {country}."
    else:
        return "ACTION: Low risk. Log connection and close alert."

# ---- SIMULATION ----
if __name__ == "__main__":
    # Testing with a known public DNS IP (Google DNS)
    target_ip = "8.8.8.8" 
    
    # Step 1: Run the API lookup
    api_response = check_ip_reputation(target_ip)
    
    # Step 2: Pass the data into automated triage logic
    playbook_decision = analyze_results(api_response)
    
    print(f"\n[Final Playbook Verdict] -> {playbook_decision}")