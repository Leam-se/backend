from routers.admin import billing_status


def test_billing_status_distinguishes_paid_pending_failed_and_canceled():
    assert billing_status({"payment_status": "paid", "status": "completed"}) == "paid"
    assert billing_status({"payment_status": "pending", "status": "initiated"}) == "pending"
    assert billing_status({"payment_status": "failed", "status": "failed"}) == "failed"
    assert billing_status({"payment_status": "expired", "status": "expired"}) == "canceled"
    assert billing_status({"payment_status": "paid", "subscription_status": "canceled"}) == "canceled"
