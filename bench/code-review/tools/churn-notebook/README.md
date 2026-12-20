# Churn scores

`churn_model.ipynb` trains a small model on three usage figures (tenure, monthly spend and
support tickets) and scores every customer.

Names and email addresses are removed before anything leaves the notebook: the shared
scores file holds customer ids and scores only.

The scores file is written to the `churn-scores` bucket for the account managers.
