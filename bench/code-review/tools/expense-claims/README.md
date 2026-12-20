# Expense claims

Staff submit expense claims and their manager approves them. A claim of 500 or more also
needs a finance director.

Amounts are validated when a claim is submitted: a claim must be positive and no more than
10,000.

Receipts are stored per claim under `RECEIPT_DIR`, and only the claim's owner can download
them.

## Running

The app runs on the finance intranet's shared web host, which signs staff in and provides
`intranet_web`. Set `CLAIMS_DB`, `RECEIPT_DIR` and `MAIL_API_KEY` in the host's settings.
