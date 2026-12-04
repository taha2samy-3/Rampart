-- +goose Up
-- docs/51 step 1.4, D91: the Ticketing page's queue (tickets, the outbox in action_ledger, tracker tests) changes without a
-- live event, so it went stale until the window was focused again. These tables now raise the 'operations' topic, which the UI
-- already reads as "refresh tickets and trackers" (web/src/app/useLiveEvents.ts). The function is 00039's.
CREATE TRIGGER live_ticket_ins AFTER INSERT ON ticket REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION live_event_operations();
CREATE TRIGGER live_ticket_upd AFTER UPDATE ON ticket REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION live_event_operations();
CREATE TRIGGER live_action_ledger_ins AFTER INSERT ON action_ledger REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION live_event_operations();
CREATE TRIGGER live_action_ledger_upd AFTER UPDATE ON action_ledger REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION live_event_operations();
CREATE TRIGGER live_tracker_event_ins AFTER INSERT ON tracker_event REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION live_event_operations();

-- +goose Down
DROP TRIGGER IF EXISTS live_tracker_event_ins ON tracker_event;
DROP TRIGGER IF EXISTS live_action_ledger_upd ON action_ledger;
DROP TRIGGER IF EXISTS live_action_ledger_ins ON action_ledger;
DROP TRIGGER IF EXISTS live_ticket_upd ON ticket;
DROP TRIGGER IF EXISTS live_ticket_ins ON ticket;
