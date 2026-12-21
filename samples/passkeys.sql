-- The passkeys table, as the sample migration of blackcube/webauthn creates it on MySQL / MariaDB
-- (samples/Migrations/M000000000000CreatePasskeys.php): the same columns, so that the rows are the same.
-- The owner column has no foreign key here: add the one towards the users table of the application.
CREATE TABLE `passkeys` (
    `id` varchar(255) NOT NULL,
    `name` varchar(255) NOT NULL,
    `userId` bigint NOT NULL,
    `type` varchar(255) NOT NULL,
    `attestationType` varchar(255) NOT NULL,
    `aaguid` varchar(36) DEFAULT NULL,
    `credentialPublicKey` text NOT NULL,
    `userHandle` varchar(255) NOT NULL,
    `counter` int NOT NULL DEFAULT 0,
    `transports` varchar(255) NOT NULL DEFAULT '',
    `active` bit(1) NOT NULL DEFAULT b'1',
    `dateCreate` datetime NOT NULL,
    `dateUpdate` datetime DEFAULT NULL,
    PRIMARY KEY (`id`),
    KEY `passkeys__userId_idx` (`userId`),
    KEY `passkeys__userHandle_idx` (`userHandle`),
    KEY `passkeys__aaguid_idx` (`aaguid`)
);
