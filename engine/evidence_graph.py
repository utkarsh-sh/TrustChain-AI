def build_evidence_graph(result):
    nodes = []
    edges = []
    identifiers = set()

    def node(identifier, label, kind, **attributes):
        if identifier not in identifiers:
            identifiers.add(identifier)

            nodes.append({
                "id": identifier,
                "label": label,
                "type": kind,
                **attributes
            })

        return identifier

    def edge(source, target, relationship):
        edges.append({
            "source": source,
            "target": target,
            "relationship": relationship
        })

    decision = node(
        "decision",
        result["decision"],
        "decision",
        risk_score=result["risk_score"],
        confidence=result["decision_confidence"]
    )

    model = node(
        "model",
        result["prediction"]["model"],
        "model",
        probability=result["prediction"][
            "malicious_probability"
        ]
    )

    confidence = node(
        "confidence",
        "Evidence-adjusted confidence",
        "confidence",
        value=result["decision_confidence"]
    )

    edge(model, decision, "INFORMS")
    edge(model, confidence, "CONTRIBUTES_TO")
    edge(confidence, decision, "INFORMS")

    explanations = {
        item["feature"]: item["risk_difference"]
        for item in result["prediction"][
            "feature_explanations"
        ]
    }

    for item in result["evidence"]:
        feature = item["feature"]

        source = node(
            "source:" + item["source"],
            item["source"],
            "source",
            provenance_type=item["provenance_type"]
        )

        evidence = node(
            "feature:" + feature,
            feature.replace("_", " ").title(),
            "evidence",
            observed_value=item["observed_value"],
            model_value=item["model_value"],
            status=item["status"],
            reliability=item["reliability"],
            risk_difference=explanations.get(
                feature, 0
            )
        )

        edge(
            source,
            evidence,
            "REPORTED_BY_SIMULATED_SOURCE"
            if item["status"] == "OBSERVED"
            else "EXPECTED_SOURCE"
        )

        edge(evidence, model, "MODEL_INPUT")
        edge(evidence, confidence, "AFFECTS_QUALITY")

    for index, report in enumerate(
        result.get("source_reports", [])
    ):
        source = node(
            "source:" + report["source"].strip(),
            report["source"].strip(),
            "source",
            provenance_type="SIMULATED"
        )

        report_id = node(
            f"report:{index}",
            "Additional source report",
            "source_report",
            feature=report["feature"],
            value=report["value"]
        )

        edge(source, report_id, "REPORTS")

        edge(
            report_id,
            "feature:" + report["feature"],
            "ASSERTS_VALUE"
        )

    for index, conflict in enumerate(
        result["conflicts"]
    ):
        conflict_id = node(
            f"conflict:{index}",
            conflict["message"],
            "conflict",
            severity=conflict["severity"],
            conflict_type=conflict["type"]
        )

        for feature in conflict["features"]:
            edge(
                "feature:" + feature,
                conflict_id,
                "CONFLICT_EVIDENCE"
            )

        for report_index, report in enumerate(
            result.get("source_reports", [])
        ):
            if report["feature"] in conflict["features"]:
                edge(
                    f"report:{report_index}",
                    conflict_id,
                    "RELATED_REPORT"
                )

        edge(
            conflict_id,
            confidence,
            "REDUCES_CONFIDENCE"
        )

        edge(
            conflict_id,
            decision,
            "INFLUENCES"
        )

    policy_features = {
        "POL-001": ["identity_verified"],
        "POL-002": ["resource_sensitivity", "mfa_enabled"],
        "POL-003": ["resource_sensitivity", "device_trusted"],
        "POL-004": ["failed_logins"],
        "POL-005": ["network_risk"]
    }

    for category in [
        "passed", "violations", "unresolved"
    ]:
        for policy in result["policies"][category]:
            policy_id = node(
                "policy:" + policy["policy_id"],
                policy["description"],
                "policy",
                status=policy["status"]
            )

            for feature in policy_features.get(
                policy["policy_id"], []
            ):
                edge(
                    "feature:" + feature,
                    policy_id,
                    "POLICY_INPUT"
                )

            edge(
                policy_id,
                decision,
                "OVERRIDES"
                if policy["status"] == "VIOLATION"
                else "CONSTRAINS"
            )

    return {
        "decision_id": result["decision_id"],
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "graph_type": "DECISION_EVIDENCE_GRAPH"
    }
