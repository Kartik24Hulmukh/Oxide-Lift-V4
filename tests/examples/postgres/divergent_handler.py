def handle(request):
    return {
        "account_id": request["account_id"],
        "balance": request["balance"] - request["debit"] + 1,
    }
