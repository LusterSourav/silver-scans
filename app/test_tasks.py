"""
Tests for scan pipeline tasks.
"""
import pytest
import os
import tempfile
from unittest.mock import MagicMock, patch

# Add parent directory to path
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.tasks import (
    _calculate_risk,
    _sha256,
    save_result,
    save_started,
    get_mongo_db,
)


class TestCalculateRisk:
    """Test risk score calculation."""

    def test_mvt_iocs_adds_score(self):
        scans = {"mvt": {"iocs_found": 3}}
        assert _calculate_risk(scans) == 40

    def test_yara_matches_adds_score(self):
        scans = {"yara": {"matches": [{"rule": "test"}]}}
        assert _calculate_risk(scans) == 30

    def test_virustotal_completed_malicious_high(self):
        scans = {"virustotal": {"status": "completed", "malicious": 10}}
        assert _calculate_risk(scans) == 30

    def test_virustotal_completed_malicious_low(self):
        scans = {"virustotal": {"status": "completed", "malicious": 3}}
        assert _calculate_risk(scans) == 15

    def test_virustotal_completed_clean(self):
        scans = {"virustotal": {"status": "completed", "malicious": 0}}
        assert _calculate_risk(scans) == 0

    def test_virustotal_submitted_only(self):
        scans = {"virustotal": {"status": "submitted"}}
        assert _calculate_risk(scans) == 5

    def test_static_success_adds_score(self):
        scans = {"static": {"success": True}}
        assert _calculate_risk(scans) == 5

    def test_mobsf_low_security_score(self):
        scans = {"mobsf": {"security_score": 30}}
        assert _calculate_risk(scans) == 25

    def test_mobsf_medium_security_score(self):
        scans = {"mobsf": {"security_score": 60}}
        assert _calculate_risk(scans) == 10

    def test_mobsf_high_security_score(self):
        scans = {"mobsf": {"security_score": 90}}
        assert _calculate_risk(scans) == 0

    def test_ghidra_suspicious_adds_score(self):
        scans = {"ghidra": {"output": "suspicious activity detected"}}
        assert _calculate_risk(scans) == 15

    def test_combined_scores_capped_at_100(self):
        scans = {
            "mvt": {"iocs_found": 5},
            "yara": {"matches": [{"rule": "test"}]},
            "virustotal": {"status": "completed", "malicious": 10},
            "static": {"success": True},
            "mobsf": {"security_score": 30},
            "ghidra": {"output": "suspicious"}
        }
        # 40 + 30 + 30 + 5 + 25 + 15 = 145, capped at 100
        assert _calculate_risk(scans) == 100


class TestSHA256:
    """Test SHA256 hash calculation."""

    def test_sha256_of_empty_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"")
            f.flush()
            hash_val = _sha256(f.name)
            assert hash_val == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        os.unlink(f.name)

    def test_sha256_of_known_content(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"hello world")
            f.flush()
            hash_val = _sha256(f.name)
            assert hash_val == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        os.unlink(f.name)


class TestMongoHelpers:
    """Test MongoDB helper functions."""

    @patch("app.tasks.MongoClient")
    def test_get_mongo_db(self, mock_client):
        mock_db = MagicMock()
        mock_client.return_value.__getitem__.return_value = mock_db
        
        from app.config import settings
        with patch("app.tasks.settings", settings):
            db = get_mongo_db()
            assert db == mock_db
            mock_client.assert_called_once_with(settings.mongo_url)

    @patch("app.tasks.get_mongo_db")
    def test_save_result(self, mock_get_db):
        mock_db = MagicMock()
        mock_get_db.return_value = mock_db
        
        save_result("job123", {"status": "completed"})
        
        mock_db.scans.update_one.assert_called_once()
        args, kwargs = mock_db.scans.update_one.call_args
        assert args[0] == {"job_id": "job123"}
        assert kwargs["upsert"] is True

    @patch("app.tasks.get_mongo_db")
    def test_save_started(self, mock_get_db):
        mock_db = MagicMock()
        mock_get_db.return_value = mock_db
        
        save_started("job123", "file123", "test.apk")
        
        mock_db.scans.update_one.assert_called_once()
        args, kwargs = mock_db.scans.update_one.call_args
        assert args[0] == {"job_id": "job123"}
        assert args[1]["$set"]["status"] == "started"
        assert args[1]["$set"]["file_id"] == "file123"
        assert args[1]["$set"]["filename"] == "test.apk"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])