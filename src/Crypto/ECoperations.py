from Crypto.point import point, INFINITY


def addingPoint(P, Q, PP):
    if P.is_infinity():
        return Q
    if Q.is_infinity():
        return P
    if P.x == Q.x:
        if (P.y + Q.y) % PP == 0:      # Q == -P
            return INFINITY
        return doublePoint(P, PP)      # P == Q
    lam = ((Q.y - P.y) * pow(Q.x - P.x, -1, PP)) % PP
    xR = (lam ** 2 - P.x - Q.x) % PP
    yR = (lam * (P.x - xR) - P.y) % PP
    return point(xR, yR)


def doublePoint(P, PP):
    # Formula valid for a = 0 (secp256k1)
    if P.is_infinity() or P.y == 0:
        return INFINITY
    lam = (3 * P.x ** 2 * pow(2 * P.y, -1, PP)) % PP
    xR = (lam ** 2 - 2 * P.x) % PP
    yR = (lam * (P.x - xR) - P.y) % PP
    return point(xR, yR)


def scalarMultiply(k, P, PP):
    R = INFINITY
    for i in range(k.bit_length() - 1, -1, -1):
        R = doublePoint(R, PP)
        if (k >> i) & 1:
            R = addingPoint(R, P, PP)
    return R
