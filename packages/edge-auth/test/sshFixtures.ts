// sshFixtures.ts — made once with OpenSSH 9.6 (`ssh-keygen -Y sign`), by keys that were thrown away.
export const DOCUMENT = '{"env":"staging","iss":"https://immediately.run","tenant":"public","version":3,"roles":[{"uid":"github:42","role":"operator"}]}';
export const ED25519_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwdxR6bfABU6YQSAMtsMqNRha1izulDTbsXSP/eG8+y test';
export const ED25519_SIGNATURE = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg7B3FHpt8AFTphBIAy2wyo1GFrW
LO6UNNuxdI/94bz7IAAAAIaXItcm9sZXMAAAAAAAAABnNoYTUxMgAAAFMAAAALc3NoLWVk
MjU1MTkAAABAUBfpiY0wzD1lOvtoyiMYyceQdu7qPtZhzZmCea0Ds+5ICQxYJYrNJ7kPnH
NrrIIbRxCjY2vqGojgJ3yWpwMxBQ==
-----END SSH SIGNATURE-----
`;
export const ECDSA_KEY = 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBI3oBT8bllb51jg++Wu1xP/6pXvgxFAL3zJhsNrwF+bnzHC73PfmG++2q5ho61ZrZXynarXo5A7EibgxTGCcNBQ= test';
export const ECDSA_SIGNATURE = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1NgAAAE
EEjegFPxuWVvnWOD75a7XE//qle+DEUAvfMmGw2vAX5ufMcLvc9+Yb77armGjrVmtlfKdq
tejkDsSJuDFMYJw0FAAAAAhpci1yb2xlcwAAAAAAAAAGc2hhNTEyAAAAZQAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAASgAAACEAls/ePwHc5DcuBn4K0NtywhwgTMKy0kyU/cWE3Cy9
2tAAAAAhAM3ZPDNFCUJZyA5X6C6Q8fm79WbE9byYXhqJE1WU6rjT
-----END SSH SIGNATURE-----
`;
/** By the Ed25519 key over the same text, in the namespace `git`. */
export const GIT_SIGNATURE = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg7B3FHpt8AFTphBIAy2wyo1GFrW
LO6UNNuxdI/94bz7IAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
AAAAQGb8F8iZ2p2aEyFRFIvb0wlH7Rd3K/S5w4N+9s0Q1nr+halZfdISX8MtrpVNDh2bsp
z0CjDIF59z+sWfxsB63go=
-----END SSH SIGNATURE-----
`;
