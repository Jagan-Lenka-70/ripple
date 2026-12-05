from fastapi.testclient import TestClient


def test_customer_summary_returns_order_totals(
    client: TestClient, operator_headers: dict[str, str]
) -> None:
    response = client.get("/api/v1/customers/1/summary", headers=operator_headers)
    assert response.status_code == 200
    assert response.json()["name"] == "Nova Mart"
    assert response.json()["order_count"] == 1
    assert response.json()["aggregate_order_total"] == 23800


def test_customer_summary_returns_not_found_for_unknown_customer(
    client: TestClient, operator_headers: dict[str, str]
) -> None:
    response = client.get("/api/v1/customers/9999/summary", headers=operator_headers)
    assert response.status_code == 404
