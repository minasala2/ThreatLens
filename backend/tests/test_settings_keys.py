"""API keys are write-only: the API reports whether a key is set, never its value."""


def test_api_keys_are_write_only(client) -> None:
    keys = {k["name"]: k for k in client.get("/api/settings/api-keys").json()}
    assert set(keys) == {"phishtank", "urlhaus"}

    secret = "abcd1234secret"
    saved = client.put("/api/settings/api-keys/phishtank", json={"value": f"  {secret}  "})
    assert saved.status_code == 200
    assert saved.json()["configured"] is True and saved.json()["origin"] == "settings"
    listing = client.get("/api/settings/api-keys")
    assert secret not in listing.text and secret not in saved.text

    removed = client.delete("/api/settings/api-keys/phishtank").json()
    assert removed["configured"] is False


def test_api_key_validation(client) -> None:
    assert client.put("/api/settings/api-keys/phishtank", json={"value": "has space"}).status_code == 400
    assert client.put("/api/settings/api-keys/phishtank", json={"value": "x"}).status_code == 422
    assert client.put("/api/settings/api-keys/unknown", json={"value": "abcdef"}).status_code == 404
