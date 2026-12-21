-- The passkeyDevices table, as the sample migration of blackcube/webauthn creates it on MySQL / MariaDB
-- (samples/Migrations/M000000000001CreatePasskeyDevices.php): filled by the command webauthn:refreshDevices.
CREATE TABLE `passkeyDevices` (
    `aaguid` varchar(36) NOT NULL,
    `name` varchar(255) NOT NULL,
    `iconLight` varchar(255) DEFAULT NULL,
    `iconDark` varchar(255) DEFAULT NULL,
    `dateCreate` datetime NOT NULL,
    `dateUpdate` datetime DEFAULT NULL,
    PRIMARY KEY (`aaguid`)
);
