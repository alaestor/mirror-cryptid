# Synthetic fixture state only. Keep domains distinct; never use with physical tokens.
set current [dict create \
    piv.pin 123456 piv.puk 12345678 \
    piv.management-key 010203040506070801020304050607080102030405060708 \
    openpgp.user 123456 openpgp.admin 12345678]
set replacement [dict create \
    piv.pin 654321 piv.puk 87654321 \
    piv.management-key 080706050403020108070605040302010807060504030201 \
    openpgp.user 654321 openpgp.admin 87654321]
