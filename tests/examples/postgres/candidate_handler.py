def handle(request):
    return {
        "account_id": request["account_id"],
        "balance": max(0, request["balance"] - request["debit"]),
    }
