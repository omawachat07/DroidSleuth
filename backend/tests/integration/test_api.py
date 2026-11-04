def test_health_endpoint(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert "service" in data

def test_dashboard_stats_empty(client):
    response = client.get("/api/v1/dashboard/stats")
    assert response.status_code == 200
    data = response.json()
    assert "total_analyses" in data
    assert "severity_distribution" in data

def test_demo_analysis_lifecycle(client):
    # 1. Load benchmark demo analysis
    post_resp = client.post("/api/v1/analyses/demo")
    assert post_resp.status_code == 201
    analysis_data = post_resp.json()
    analysis_id = analysis_data["id"]
    assert analysis_data["status"] == "COMPLETED"
    assert analysis_data["risk_score"] > 0

    # 2. Get Analysis Detail
    get_resp = client.get(f"/api/v1/analyses/{analysis_id}")
    assert get_resp.status_code == 200
    detail = get_resp.json()
    assert detail["filename"] == "InsecureBankv2-Benchmark.apk"
    assert len(detail["findings"]) > 0
    assert detail["metadata"]["package_name"] == "com.android.insecurebankv2"

    # 3. Filter Findings
    crit_resp = client.get(f"/api/v1/analyses/{analysis_id}/findings?severity=CRITICAL")
    assert crit_resp.status_code == 200
    crit_findings = crit_resp.json()
    assert len(crit_findings) > 0
    assert all(f["severity"] == "CRITICAL" for f in crit_findings)

    # 4. Export JSON Report
    json_resp = client.get(f"/api/v1/analyses/{analysis_id}/reports/json")
    assert json_resp.status_code == 200
    assert "application/json" in json_resp.headers["content-type"]
    report_data = json_resp.json()
    assert report_data["id"] == analysis_id

    # 5. Export PDF Report
    pdf_resp = client.get(f"/api/v1/analyses/{analysis_id}/reports/pdf")
    assert pdf_resp.status_code == 200
    assert "application/pdf" in pdf_resp.headers["content-type"]
    assert len(pdf_resp.content) > 1000
