SELECT conname::text, pg_get_constraintdef(oid)::text
FROM pg_constraint
WHERE conrelid = 'receipt_demo_items'::regclass AND contype = 'c'
ORDER BY conname;
