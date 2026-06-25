# WSO2 APIM Tenant Keystore Automation

Automation toolkit to **generate, encrypt, and rotate tenant keystores** in WSO2 API Manager.

In multi-tenant WSO2 APIM, tenant keystores live only inside the registry (under
`/_system/governance/repository/security/key-stores/`) and store **encrypted** keystore and
private-key passwords. Replacing one by hand is slow and error-prone. This toolkit automates the
full flow end to end.

> ⚠️ **Disclaimer:** This is a community utility, not an official WSO2 product or supported tool.
> Always test in a lower environment and back up the existing tenant keystore before running it in production.

## What it does

For a given tenant, the script:

1. Generates a new tenant keystore (`keytool`, RSA 2048, configurable validity)
2. Generates the WSO2-compatible **encrypted** keystore and private-key passwords via the Java client
3. Base64-encodes the keystore and uploads it as a temporary registry resource (`ResourceAdminService`)
4. Deletes the existing keystore and renames the temporary one to the original name (within the same session)
5. Validates each step and reports success

## Repository structure

```
.
├── rotate-tenant-keystore.sh          # Main automation script (configure & run this)
├── tenant-keystore-change-2.0.jar     # Java client that produces the encrypted password values
└── wso2-tenant-keystore-change/       # Java client source (rebuild with Maven if needed)
```

## Prerequisites

- A running WSO2 API Manager instance (tested on **APIM 4.x**, single-node and distributed)
- The target tenant already created in APIM
- Valid tenant admin credentials
- Network access from the machine running the script to the APIM server
- `ResourceAdminService` accessible
- Java 11+ and `keytool` on the PATH

## Usage

1. Clone the repository:

   ```bash
   git clone https://github.com/DamithHarshanaS/wso2-apim-tenant-keystore-automation.git
   cd wso2-apim-tenant-keystore-automation
   ```

2. Open `rotate-tenant-keystore.sh` and fill in the placeholder inputs at the top:
   tenant domain, tenant admin credentials, APIM host, tenant keystore/key passwords,
   certificate validity (in days), the **primary keystore** path/passwords/alias, the Java path,
   and the path to the JAR.

3. Run it:

   ```bash
   ./rotate-tenant-keystore.sh
   ```

The script generates the keystore, produces the encrypted passwords, checks APIM connectivity,
uploads the temporary keystore, captures the session, replaces the old keystore, and confirms success.

### Tenant keystore naming convention

For a tenant `example.com`, the keystore must use: alias `example.com`, certificate CN `example.com`,
and file name `example-com.jks` (dots become dashes).

## Building the Java client from source

```bash
cd wso2-tenant-keystore-change
mvn clean package
# output: target/tenant-keystore-change-2.0.jar
```

The client encrypts the plaintext password using the **primary keystore** certificate and produces
WSO2's self-contained cipher-metadata value (`{c, t, tp, tpd}`, Base64-encoded) that can be stored
in the registry.

```bash
java -cp tenant-keystore-change-2.0.jar \
  org.wso2.carbon.keystore.change.MainGenerator \
  --quiet \
  "<plaintext_password>" \
  "<primary_keystore_path>" \
  "<primary_keystore_password>" \
  "<primary_key_alias>"
```

## Notes

- Back up the existing tenant keystore before running — the old keystore is deleted during the swap.
- The delete and rename steps reuse the same authenticated session (`JSESSIONID`); the script handles this automatically.
- The exact internal-crypto format can depend on your server's configured crypto provider, so validate on a lower environment first.
