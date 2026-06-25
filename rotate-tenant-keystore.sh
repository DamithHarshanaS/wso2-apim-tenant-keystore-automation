#!/bin/bash
set -e

# ============================================================
# WSO2 Tenant Keystore Automation Script
# ============================================================
# This script will:
# 1. Generate new tenant keystore
# 2. Encrypt passwords using primary keystore
# 3. Upload keystore to tenant registry
# 4. Replace existing tenant keystore
#
# ⚠️ Impact: Existing tenant keystore will be replaced
# ============================================================

# ------------------------------------------------------------
# PREREQUISITES
# ------------------------------------------------------------
# 1. Tenant must already exist in APIM
# 2. Tenant admin credentials must be valid
# 3. Script must be executed from a machine that can access APIM
# 4. Java 11+ required
# 5. ResourceAdminService must be accessible
# ------------------------------------------------------------
 
########################################
# INPUTS
########################################

# ------------------------------------------------------------
# This script automates the tenant keystore configuration/update
# process in WSO2 API Manager for a given tenant.
# 
# Update all below parameters with correct tenant, APIM server,
# and primary keystore details before executing the script.
# Ensure sensitive credentials are handled securely and it is
# recommended to test in a lower environment first.
# ------------------------------------------------------------
########################################
# INPUTS (UPDATE ALL PLACEHOLDERS)
########################################

# ------------------------------------------------------------
# Provide tenant details
# ------------------------------------------------------------
TENANT_DOMAIN="<TENANT_DOMAIN>"                 # e.g., example.com
ADMIN_USER="admin@${TENANT_DOMAIN}"             # Tenant admin username
ADMIN_PASS="<TENANT_ADMIN_PASSWORD>"            # Tenant admin password

# ------------------------------------------------------------
# Provide APIM server and tenant keystore details
# ------------------------------------------------------------
WSO2_HOST="https://<APIM_HOST>:9443"            # APIM hostname
TENANT_STORE_PASS="<TENANT_KEYSTORE_PASSWORD>"  # Tenant keystore password
TENANT_KEY_PASS="<TENANT_PRIVATE_KEY_PASSWORD>" # Tenant private key password

# NOTE:
# VALIDITY_PERIOD is in days
# 3650 = 10 years
# 7300 = 20 years
VALIDITY_PERIOD="<VALIDITY_DAYS>"

# ------------------------------------------------------------
# Primary (super tenant) keystore details
# ------------------------------------------------------------
WSO2_KEYSTORE_FILE="<PRIMARY_KEYSTORE_PATH>"    # e.g., <APIM_HOME>/repository/resources/security/wso2carbon.jks
WSO2_STORE_PASS="<PRIMARY_KEYSTORE_PASSWORD>"   # Primary keystore password
WSO2_KEY_PASS="<PRIMARY_KEY_PASSWORD>"          # Primary private key password
WSO2_ALIAS="<PRIMARY_KEY_ALIAS>"                # Primary key alias

# ------------------------------------------------------------
# Java client configuration
# ------------------------------------------------------------
JAVA_CMD="<JAVA_PATH>/bin/java"                 # Path to Java
JAR="<PATH_TO_JAR>/tenant-keystore-change-2.0.jar"


########################################
# DERIVED VALUES
########################################
TENANT_DASHED="${TENANT_DOMAIN//./-}"
KEYSTORE_NAME="${TENANT_DASHED}.jks"
TEMP_KEYSTORE_NAME="${TENANT_DASHED}-temp.jks"
KEYSTORE_FILE="${KEYSTORE_NAME}"

REGISTRY_PATH="/_system/governance/repository/security/key-stores"

BASIC_AUTH=$(printf "%s:%s" "$ADMIN_USER" "$ADMIN_PASS" | base64)

########################################
# SOAP SUCCESS VALIDATION
########################################
assert_delete_success () {
  local RESPONSE="$1"

  if ! echo "$RESPONSE" | grep -q "<ns:deleteResponse"; then
    echo "❌ deleteResponse not found"
    echo "$RESPONSE"
    exit 1
  fi

  if ! echo "$RESPONSE" | grep -q "<ns:return>true</ns:return>"; then
    echo "❌ deleteResponse returned false"
    echo "$RESPONSE"
    exit 1
  fi
}

assert_rename_success () {
  local RESPONSE="$1"

  if ! echo "$RESPONSE" | grep -q "<ns:renameResourceResponse"; then
    echo "❌ renameResourceResponse not found"
    echo "$RESPONSE"
    exit 1
  fi

  if ! echo "$RESPONSE" | grep -q "<ns:return>true</ns:return>"; then
    echo "❌ renameResourceResponse returned false"
    echo "$RESPONSE"
    exit 1
  fi
}


########################################
# 1. GENERATE KEYSTORE
########################################
[ -f "${KEYSTORE_FILE}" ] && rm -f "${KEYSTORE_FILE}"

echo ">> Generating keystore ${KEYSTORE_FILE}"

keytool -genkeypair \
  -alias "${TENANT_DOMAIN}" \
  -keyalg RSA \
  -keysize 2048 \
  -validity "${VALIDITY_PERIOD}" \
  -keystore "${KEYSTORE_FILE}" \
  -dname "CN=${TENANT_DOMAIN}, OU=WSO2 APIM, O=WS02, L=LK, ST=LK, C=IN" \
  -ext "SAN=DNS:${TENANT_DOMAIN},DNS:localhost" \
  -storepass "${TENANT_STORE_PASS}" \
  -keypass "${TENANT_KEY_PASS}"

########################################
# 2. GENERATE ENCRYPTED PASSWORDS
########################################
echo ">> Generating encrypted passwords using Java client"


echo "Keystore path: $(pwd)/${KEYSTORE_FILE}"

ENCRYPTED_KEYSTORE_PASSWORD=$(
  "${JAVA_CMD}" -cp "${JAR}" \
  org.wso2.carbon.keystore.change.MainGenerator \
  --quiet \
  "${TENANT_STORE_PASS}" \
  "${WSO2_KEYSTORE_FILE}" \
  "${WSO2_STORE_PASS}" \
  "${WSO2_ALIAS}"
)


ENCRYPTED_PRIVATEKEY_PASSWORD=$(
  "${JAVA_CMD}" -cp "${JAR}" \
  org.wso2.carbon.keystore.change.MainGenerator \
  --quiet \
   "${TENANT_KEY_PASS}" \
  "${WSO2_KEYSTORE_FILE}" \
  "${WSO2_STORE_PASS}" \
  "${WSO2_ALIAS}"
)


if [[ -z "$ENCRYPTED_KEYSTORE_PASSWORD" || -z "$ENCRYPTED_PRIVATEKEY_PASSWORD" ]]; then
  echo "ERROR: Failed to generate encrypted passwords"
  exit 1
fi


echo ">> Encrypted values generated successfully"

########################################
# 3. BASE64 ENCODE (SINGLE LINE)
########################################
echo ">> Base64 encoding keystore"
KEYSTORE_BASE64=$(base64 -i "${KEYSTORE_FILE}" | tr -d '\n')

########################################
# 4. Check APIM connectivity
########################################

echo ">> Checking APIM connectivity..."
if ! curl -k -s "${WSO2_HOST}/services/Version" >/dev/null; then
  echo "❌ Cannot reach APIM server at ${WSO2_HOST}"
  echo "Check hostname, port, or network connectivity"
  exit 1
fi
echo "✅ APIM reachable"



########################################
# 5. UPLOAD TEMP KEYSTORE
########################################
echo ">> Uploading temp keystore to registry"

UPLOAD_RESPONSE=$(curl -k -i -s \
  -X POST \
  "${WSO2_HOST}/services/ResourceAdminService.ResourceAdminServiceHttpsSoap11Endpoint" \
  -H "Authorization: Basic ${BASIC_AUTH}" \
  -H "Content-Type: text/xml; charset=UTF-8" \
  -H "SOAPAction: urn:addResource" \
  --data "
<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\"
                  xmlns:ser=\"http://services.resource.registry.carbon.wso2.org\">
  <soapenv:Header/>
  <soapenv:Body>
    <ser:addResource>
      <ser:path>${REGISTRY_PATH}/${TEMP_KEYSTORE_NAME}</ser:path>
      <ser:content>${KEYSTORE_BASE64}</ser:content>
      <ser:properties>
        <ser:array>type</ser:array>
        <ser:array>jks</ser:array>
      </ser:properties>

      <ser:properties>
          <ser:array>password</ser:array>
          <ser:array>${ENCRYPTED_KEYSTORE_PASSWORD}</ser:array>
      </ser:properties>

      <ser:properties>
          <ser:array>privatekeyAlias</ser:array>
          <ser:array>${TENANT_DOMAIN}</ser:array>
      </ser:properties>

      <ser:properties>
          <ser:array>privatekeyPass</ser:array>
          <ser:array>${ENCRYPTED_PRIVATEKEY_PASSWORD}</ser:array>
      </ser:properties>
    </ser:addResource>
  </soapenv:Body>
</soapenv:Envelope>
")

########################################
# 6. EXTRACT JSESSIONID
########################################
JSESSIONID=$(echo "$UPLOAD_RESPONSE" | grep -i "Set-Cookie" | grep JSESSIONID | sed 's/.*JSESSIONID=\([^;]*\).*/\1/')

if [ -z "$JSESSIONID" ]; then
  echo "ERROR: Failed to extract JSESSIONID"
  exit 1
fi

echo ">> JSESSIONID captured: $JSESSIONID"

echo "⚠️  IMPORTANT: Ensure a backup of existing tenant keystore is available before proceeding"


########################################
# 7. DELETE EXISTING KEYSTORE
########################################
echo ">> Deleting existing keystore"

DELETE_RESPONSE=$(curl -k -s \
  -X POST \
  "${WSO2_HOST}/services/ResourceAdminService.ResourceAdminServiceHttpsSoap12Endpoint" \
  -H "Authorization: Basic ${BASIC_AUTH}" \
  -H "Content-Type: application/soap+xml;charset=UTF-8" \
  -H "Cookie: JSESSIONID=${JSESSIONID}" \
  --data "
<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"
               xmlns:ser=\"http://services.resource.registry.carbon.wso2.org\">
  <soap:Header/>
  <soap:Body>
    <ser:delete>
      <ser:pathToDelete>${REGISTRY_PATH}/${KEYSTORE_NAME}</ser:pathToDelete>
    </ser:delete>
  </soap:Body>
</soap:Envelope>
")

assert_delete_success "$DELETE_RESPONSE"
echo "✅ deleteResponse returned true"

########################################
# 8. RENAME TEMP → ORIGINAL
########################################
echo ">> Renaming temp keystore to original name"

RENAME_RESPONSE=$(curl -k -s \
  -X POST \
  "${WSO2_HOST}/services/ResourceAdminService.ResourceAdminServiceHttpsSoap12Endpoint" \
  -H "Authorization: Basic ${BASIC_AUTH}" \
  -H "Content-Type: application/soap+xml;charset=UTF-8" \
  -H "Cookie: JSESSIONID=${JSESSIONID}" \
  --data "
<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"
               xmlns:ser=\"http://services.resource.registry.carbon.wso2.org\">
  <soap:Header/>
  <soap:Body>
    <ser:renameResource>
      <ser:parentPath>${REGISTRY_PATH}/</ser:parentPath>
      <ser:oldResourcePath>${REGISTRY_PATH}/${TEMP_KEYSTORE_NAME}</ser:oldResourcePath>
      <ser:newResourceName>${KEYSTORE_NAME}</ser:newResourceName>
    </ser:renameResource>
  </soap:Body>
</soap:Envelope>
")

assert_rename_success "$RENAME_RESPONSE"
echo "✅ renameResourceResponse returned true"
########################################
# DONE
########################################
echo "✅ Tenant keystore rotation completed for ${TENANT_DOMAIN}"

