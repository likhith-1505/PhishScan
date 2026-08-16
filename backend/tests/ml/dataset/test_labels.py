from __future__ import annotations

import pytest

from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.labels import Label, normalize_label


class TestNormalizeLabel:
    @pytest.mark.parametrize("raw", ["phishing", "Phishing", " PHISHING ", "phish", "bad", "malicious", "1", "true", "yes"])
    def test_phishing_aliases_normalize_to_phishing(self, raw: str) -> None:
        assert normalize_label(raw, source="test") is Label.PHISHING

    @pytest.mark.parametrize("raw", ["legitimate", "Legitimate", "legit", "good", "benign", "0", "false", "no"])
    def test_legitimate_aliases_normalize_to_legitimate(self, raw: str) -> None:
        assert normalize_label(raw, source="test") is Label.LEGITIMATE

    def test_unrecognized_label_raises(self) -> None:
        with pytest.raises(DatasetError) as excinfo:
            normalize_label("suspicious", source="test")
        assert excinfo.value.code is DatasetErrorCode.UNPARSEABLE_RECORD

    def test_no_third_class_exists(self) -> None:
        assert set(Label) == {Label.LEGITIMATE, Label.PHISHING}

    def test_is_phishing_property(self) -> None:
        assert Label.PHISHING.is_phishing is True
        assert Label.LEGITIMATE.is_phishing is False
