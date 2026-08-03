import secrets
from random import randrange
from sympy import randprime, factorint, isprime

def setup(sec_par=256):
    # generate large random prime q
    # find a big prime divisor of q-1
    # find an element g mod q of order p (this will be the generator)
    # ...
    while True:
        p = randprime(2, pow(2, sec_par))
        q = 2*p+1

        if isprime(q):
            break

    # keep guessing until g falls in the subgroup of order p. Since g >= 2 it is
    # never 1, so g^p == 1 already means its order is exactly p (p is prime).

    g = randrange(2, p)

    while pow(g, p, q) != 1:
        g  = randrange(2,p)

    return g, p, q 

def verify(g, h, q, u, c, z): 
    return pow(g, z, q) == (u * pow(h, c, q) % q)

def prove_1(g, p, q):
    # we need to commit with a random variable
    r = secrets.randbelow(p)
    u = pow(g, r, q) # g^r mod q
    return r, u

def prove_2(q, p, r, x):
    # we need to commit with a random variable
    c = secrets.randbelow(p) # that way it belongs to Z_p
    z = (r + c * x) % p
    return c, z

def main():
    # Given a start birthday (fixed)
    # we give it to a prover        
    birthday = 15122003
    g, p, q = setup()

    x = birthday
    assert x < p
    h = pow(g, x, q)    # g^x mod q (public) 


    r, commitment = prove_1(g, p, q)
    c, z = prove_2(q, p, r, x)

    verification = verify(g, h, q, commitment, c, z)
    print(verification)

if __name__=="__main__":
    main()
