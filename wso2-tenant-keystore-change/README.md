# Keystore Migrator

The purpose of this tool is to decrypt endpoint security client secrets and secrets defined in the deployment.toml file
that were encrypted using a specific keystore, and then re-encrypt them using a new keystore.

## How to build

Checkout the source and execute the following command from the project home folder:
```mvn clean install```

## How to run

> **Note:**
> **Before you begin, take a backup of the existing product and database. This backup is necessary in case the migration
causes issues in the existing database.**
>

1. You can build the project from source (Use JDK 8)
2. Update the keyChange.xml file located in the `resources` directory
   The keyChange.xml file, provided with this tool, is the configuration file where you must provide all the necessary
   details about your system.
    1. Enter the information about the old keystore as shown below.
    ```
        <OldKey>
            <KeyPath><location-path>/<old-key-store-name>.jks</KeyPath>
            <KeyPass><old-key-store-password></KeyPass>
            <KeyAlias><old-key-store-alias></KeyAlias>
        </OldKey
    ```

    2. Enter the information about the new keystore as shown below.
    ```
    <NewKey>
        <KeyPath><location-path>/<new-key-store-name>.jks</KeyPath>
        <KeyPass><new-key-store-password></KeyPass>
        <KeyAlias><new-key-store-alias></KeyAlias>
    </NewKey>
    ```
    4. Enter the super admin username as shown below.
       ```
       <adminUsername>admin</adminUsername>
       ```

    5. Specify the path where the output file containing the updated API IDs will be saved, as shown below.
       ```
       <outFilePath>/mnt/usr/data</outFilePath>
       ```

    6. Copy the configuration files and JAR to your product server.
       Once you have done the necessary changes to the keyChange.xml file as explained above, continue with the
       following steps:

        1. Copy the keyChange.xml and keyChange.xsd files to the `<PRODUCT_HOME>/repository/conf/` directory.
        2. Copy the keystore.migrator-1.0.jar file downloaded in step 1 to
           the `<PRODUCT_HOME>/repository/components/dropins/` directory.
    7. Place the new keystore files in the `<PRODUCT_HOME>/repository/resources/security/` directory.

    8. Start the server with the system property `migrateKeyStore`. (./wso2server.sh -DmigrateKeyStore=true)
       You will see the following log upon the start of the migration tool:
         ```
         Keystore Migrator bundle activated successfully and starting to decrypt and encrypt data.
         ```
       Now the required changes will be done in the registry with the keystore changes, and upon completion, you will
       see the following log:
         ```
         Keystore migration is completed.
         ```

    9. Stop the server and remove the keystore.migrator-1.0.jar, keyChange.xml, and keyChange.xsd files.
    10. Modify the internal keystore configs in `repository/conf/deployment.toml` properly with new keystore details.
     ```
    [keystore.internal]
   file_name =  "new-wso2carbon.jks"
   type =  "JKS"
   password =  "wso2carbon"
   alias =  "wso2carbon"
   key_password =  "wso2carbon"
    ```

    11. Start the server, and all encrypted entries can now be successfully decrypted using the new keystore.