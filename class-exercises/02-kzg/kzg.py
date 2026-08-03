from random import randrange, randint
from py_arkworks_bls12381 import G1Point, G2Point, GT, Scalar
import numpy as np 

g1_generator = G1Point()
g2_generator = G2Point()
    
#### AUXILIARY FUNCTIONS

def create_polynomial(d):
    # polinomio random grado d
    coefficients = []
    for i in range(d):
        coefficients.append(randint(1,255))
    return coefficients


def eval_s(s, coeffs):
    # evalua los coefs en la suma de a_i * s^i
    d = len(coeffs)
    z = 0
    for i in range(d):
        z += coeffs[i] * pow(s, i)

    return z

#########  

def trusted_setup(d):
    tau = Scalar(randint(2, pow(2, 255)))

    # tau^0, tau^1, ..., tau^d (la reduccion mod r es automatica)
    powers_of_tau = [Scalar(1)]
    for i in range(d):
        powers_of_tau.append(powers_of_tau[-1] * tau)

    ck = [g1_generator * p for p in powers_of_tau]
    vk = [g2_generator, g2_generator * tau]

    return ck, vk

def commit(ck, coeffs):
    comm = g1_generator * Scalar(0)
    n = len(coeffs)

    for i in range(n):
        comm += ck[i] * Scalar(coeffs[i])

    return comm

def eval(ck, s, coeffs: list):
    print("coeffs", coeffs)
    n = len(coeffs)
    z = eval_s(s, coeffs)

    coeffs.reverse()

    f = np.poly1d(coeffs)
    den = np.poly1d([1, -s]) # X - s
    q_cociente, q_resto = np.polydiv(f, den)

    # q_cociente viene de mayor a menor grado
    q_coeffs = [int(c) for c in q_cociente.c][::-1]

    comm = commit(ck, q_coeffs)
    return comm, z

def verify(vk, comm, s, z, proof):
    left = GT.pairing(comm - g1_generator * Scalar(z), vk[0]) 
    right = GT.pairing(proof, vk[1] - g2_generator * Scalar(s))
    return left == right

if __name__ == "__main__":
    d = 16
    ck, vk = trusted_setup(d)

    coefs = create_polynomial(16)

    comm = commit(ck, coefs)
    print("comm", comm)
    
    s = randint(1,19)
    proof, z = eval(ck, s, coefs)
    print("proof", proof)

    print("verify", verify(vk, comm, s, z, proof))
