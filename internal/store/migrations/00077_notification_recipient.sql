-- +goose Up
-- expand-safe: adds a nullable column; NULL keeps today's meaning (every member of the tenant), so older code reads on (C8, D188).

-- One member a notification is for, as the API names a person ("user:<e-mail>", lower case): a note that mentions
-- them. NULL is a notification for everyone in the tenant, as before.
ALTER TABLE notification ADD COLUMN IF NOT EXISTS recipient TEXT CHECK (recipient IS NULL OR recipient = lower(recipient));
CREATE INDEX IF NOT EXISTS idx_notification_recipient ON notification (tenant_id, recipient, created_at DESC) WHERE recipient IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS idx_notification_recipient;
ALTER TABLE notification DROP COLUMN IF EXISTS recipient;
