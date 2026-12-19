-- Reverting the history feature does not change live keys or queued work.
DROP TRIGGER certificate_issuance_changed ON certificates;
DROP FUNCTION record_certificate_issuance();
DROP TABLE certificate_issuances;
