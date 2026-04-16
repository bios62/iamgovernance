source $HOME/py314/bin/activate
python mcp_iam_domain.py \
    --oci-config ~/.oci/config \
    --oci-profile $OCIENV \
    --host 0.0.0.0 \
    --port 8001 &
python mcp_iam_audit.py \
    --oci-config ~/.oci/config \
    --oci-profile $OCIENV \
    --compartment-id $OCID \
    --host 0.0.0.0 \
    --port 8002
python mcp_governance_snapshot.py \
    --oci-config ~/.oci/config \
    --oci-profile $OCIENV \
    --db-host localhost \
    --db-port 3306 \
    --db-user root \
    --db-password $MYSQLPASSWORD \
    --db-name iam_governance \
    --host 0.0.0.0 \
    --port 8003

