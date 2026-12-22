"""A new assessment without optional scores/weights must save successfully."""
import boto3
import pytest
from moto import mock_aws

from models.maturity import AssessmentCreate, DimensionWeights
from services.maturity_service import MaturityService


@pytest.mark.parametrize("optional", [{}, {"scores": None, "weights": None}])
def test_new_assessment_uses_defaults_and_round_trips(monkeypatch, optional):
    with mock_aws():
        dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
        dynamodb.create_table(
            TableName="test-maturity-defaults",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        monkeypatch.setattr("services.maturity_service.aws_clients.resource", lambda *args, **kwargs: dynamodb)
        service = MaturityService("test-maturity-defaults")
        assessment = service.create(AssessmentCreate(name="New assessment", **optional), created_by="tester@example.org")
        restored = service.get(assessment.assessment_id)
        assert restored is not None
        assert restored.scores == {}
        assert restored.weights == DimensionWeights()
        assert restored.computed.answered == 0
        assert restored.computed.completion == 0
        assert restored.created_by == "tester@example.org"
