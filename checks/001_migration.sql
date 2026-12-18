CREATE TABLE receipt_demo_items (
    id integer PRIMARY KEY,
    sku text NOT NULL UNIQUE,
    qty integer NOT NULL CHECK (qty >= 0)
);
INSERT INTO receipt_demo_items (id, sku, qty) VALUES
    (1, 'A-100', 5),
    (2, 'B-200', 7),
    (3, 'C-300', 5);
