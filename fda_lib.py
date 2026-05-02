import json
import threading
from operator import xor
from functools import reduce
from Crypto.Cipher import DES

class Operations:

    def __init__(self):

        self.E = [
                    32, 1, 2, 3, 4, 5,
                    4, 5, 6, 7, 8, 9,
                    8, 9, 10, 11, 12, 13,
                    12, 13, 14, 15, 16, 17,
                    16, 17, 18, 19, 20, 21,
                    20, 21, 22, 23, 24, 25,
                    24, 25, 26, 27, 28, 29,
                    28, 29, 30, 31, 32, 1]
        
        self.P = [
                    16, 7, 20, 21,
                    29, 12, 28, 17,
                    1, 15, 23, 26,
                    5, 18, 31, 10,
                    2, 8, 24, 14,
                    32, 27, 3, 9,
                    19, 13, 30, 6,
                    22, 11, 4, 25
                ]
        
        self.IP_inv = [
                        40, 8, 48, 16, 56, 24, 64, 32,
                        39, 7, 47, 15, 55, 23, 63, 31,
                        38, 6, 46, 14, 54, 22, 62, 30,
                        37, 5, 45, 13, 53, 21, 61, 29,
                        36, 4, 44, 12, 52, 20, 60, 28,
                        35, 3, 43, 11, 51, 19, 59, 27,
                        34, 2, 42, 10, 50, 18, 58, 26,
                        33, 1, 41, 9, 49, 17, 57, 25
                    ]
        
        self.IP = [
                    58, 50, 42, 34, 26, 18, 10, 2,
                    60, 52, 44, 36, 28, 20, 12, 4,
                    62, 54, 46, 38, 30, 22, 14, 6,
                    64, 56, 48, 40, 32, 24, 16, 8,
                    57, 49, 41, 33, 25, 17, 9, 1,
                    59, 51, 43, 35, 27, 19, 11, 3,
                    61, 53, 45, 37, 29, 21, 13, 5,
                    63, 55, 47, 39, 31, 23, 15, 7
                ]
        
        self.Sboxes = [
            [
                [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
                [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
                [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
                [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
            ],

            [

                [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
                [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
                [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
                [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]
            ],

            [
                [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
                [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
                [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
                [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]
            ],

            [
                [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
                [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
                [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
                [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]
            ],

            [
                [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
                [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
                [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
                [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]
            ],

            [
                [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
                [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
                [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
                [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]
            ],

            [
                [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
                [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
                [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
                [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]
            ],

            [
                [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
                [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
                [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
                [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
            ]
        ]

        self.PC1 = [
            57, 49, 41, 33, 25, 17, 9,
            1, 58, 50, 42, 34, 26, 18,
            10, 2, 59, 51, 43, 35, 27,
            19, 11, 3, 60, 52, 44, 36,
            63, 55, 47, 39, 31, 23, 15,
            7, 62, 54, 46, 38, 30, 22,
            14, 6, 61, 53, 45, 37, 29,
            21, 13, 5, 28, 20, 12, 4
        ]

        self.PC2 = [
            14, 17, 11, 24, 1, 5,
            3, 28, 15, 6, 21, 10,
            23, 19, 12, 4, 26, 8,
            16, 7, 27, 20, 13, 2,
            41, 52, 31, 37, 47, 55,
            30, 40, 51, 45, 33, 48,
            44, 49, 39, 56, 34, 53,
            46, 42, 50, 36, 29, 32
        ]

    def expand(self, data : list):
        
        assert len(data) == 32
        expanded = [data[i-1] for i in self.E]
        assert len(expanded) == 48

        return expanded
        
    def p_permute(self, data : list):
        
        assert len(data) == 32
        permuted = [data[i-1] for i in self.P]
        assert len(permuted) == 32

        return permuted
    
    def ip_inv_permute(self, data: list):
        
        assert len(data) == 64
        permuted = [data[i-1] for i in self.IP_inv]
        assert len(permuted) == 64

        return permuted
    
    def ip_permute(self, data: list):
        
        assert len(data) == 64
        permuted = [data[i-1] for i in self.IP]
        assert len(permuted) == 64

        return permuted
    
    def p_inv_permute(self, data: list):
       
       assert (len(data) == 32)

       permuted = [0] * 32
    
       for i in range(len(data)):
           permuted[self.P[i] - 1] = data[i]

       return permuted

    def swap(self, data: list):
        
        assert len(data) == 64
        return data[32:]+data[:32]

    def SBox(self, Sbox_number:int, data: list):
        
        assert len(data) == 6
        assert Sbox_number < 8 and Sbox_number >= 0

        row_index = data[0] * 2 + data[5]
        col_index = data[1] * 8 + data[2] * 4 + data[3] * 2 + data[4]

        Sbox = self.Sboxes[Sbox_number]
        return [ int(b) for b in f"{Sbox[ row_index][col_index ]:04b}"]
        
    def PC1_inv(self, data: list):
        
        assert len(data) == 56

        inversed = [-1] * 64

        for i in range(56):
            original_pos = self.PC1[i] - 1
            inversed[original_pos] = data[i]

        return inversed

    def PC2_inv(self, data: list):
        
        assert len(data) == 48

        inversed = [-1] * 56

        for i in range(48):
            original_pos = self.PC2[i] - 1
            inversed[original_pos] = data[i]

        return inversed

    def get_PC2_missings(self):
        return [ i for i in range(56) if i + 1 not in self.PC2  ]

    def insert_parity_bits(self, data: list):

        assert len(data) == 56
        assert all(bit in (0, 1) for bit in data) 

        full = [] 

        for i in range(8):
            # parity_position = (i+1)*7 + i
            byte = data[i*7 : (i+1)*7 ]

            parity = reduce(xor, byte)

            full += byte
            full.append(parity ^ 1)

        return full

    def bits_to_bytes(self, bits):
        assert len(bits) % 8 == 0
        assert all(b in (0, 1) for b in bits)

        out = bytearray()
        for i in range(0, len(bits), 8):
            byte = 0
            for bit in bits[i:i+8]:
                byte = (byte << 1) | bit
            out.append(byte)

        return bytes(out)

    def check_des_key(self, candidate_bits, plaintext_hex, ciphertext_hex):
        key = self.bits_to_bytes(candidate_bits)

        plaintext = bytes.fromhex(plaintext_hex)
        expected_ciphertext = bytes.fromhex(ciphertext_hex)

        cipher = DES.new(key, DES.MODE_ECB)
        actual_ciphertext = cipher.encrypt(plaintext)

        return actual_ciphertext == expected_ciphertext, actual_ciphertext.hex(" ").upper(), key.hex(" ").upper()



class Data:

    def __init__(self, path):
        
        self.path = path
        self.data_json = self.load_data(path=self.path)
        self.cipher = self.get_cipher()
        self.plain  = self.get_plain()
        self.faulty = self.get_faulty()

        self.cipher_bin = self.tobin(self.cipher)
        self.plain_bin = self.tobin(self.plain)
        self.faulty_bin = [self.tobin(f) for f in self.faulty]

    # ? takes a string, return its Bin representation
    def tobin(self, data: str) -> list:

        data = data.strip().replace(" ", "")
        data_bin = []

        for byte in bytes.fromhex(data):
            bin_str = f"{byte:08b}"

            for bit in bin_str:
                data_bin.append(int(bit))
        

        return data_bin

    # ? read data from the json file
    def load_data(self, path: str) :
        
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)

        except FileNotFoundError:
            print(f"[ERROR]\t{path} file not found")
        except json.JSONDecodeError as e:
            print(f"Invalid JSON: {e}")


        return data 

    def get_cipher(self):
        
        return self.data_json["cipher"].strip().replace(" ", "")
    
    def get_plain(self):
        
        return self.data_json["plain"].strip().replace(" ", "")
    
    def get_faulty(self):
        
        return [d.strip().replace(" ", "") for d in self.data_json["faulty"]]

class DFA:

    def __init__(self, data_path : str ="./data.json"):
        
        self.operator = Operations()
        self.data = Data(path=data_path)


        # * this is the output if round 16 in DES
        self.L16_R16 = self.operator.swap(
            self.operator.ip_permute(self.data.cipher_bin)
        )

        self.L_16, self.R_16 = self.L16_R16[0:32], self.L16_R16[32:]

    def int_to_bits6(self, x):
        
        return [int(b) for b in f"{x:06b}"]


    def SBox_attack(self, index: int, E_L16: list, E_L16i: list, P_1_Delta: list):

        candidates = []

        E_L16 = E_L16[6*index : 6*(index+1)]
        E_L16i = E_L16i[6*index : 6*(index+1)]

        E_L16 = int("".join(str(b) for b in E_L16), 2)
        E_L16i = int("".join(str(b) for b in E_L16i), 2)
        
        Delta_part =P_1_Delta[4*index : 4*(index + 1)] 
        
        for candidate_key in range(2**6): # values of key candidates
            xored_with_key = E_L16 ^ candidate_key
            xored_with_keyi = E_L16i ^ candidate_key

            sbox = self.operator.SBox(index, self.int_to_bits6(xored_with_key))
            sboxi = self.operator.SBox(index, self.int_to_bits6(xored_with_keyi))

            diff = [ x ^ y for x,y in  zip(sbox, sboxi)]




            if diff == Delta_part:
                candidates.append(candidate_key)
        """
            candidates = 
                        [
                            [000000],[000000],[000000],[000000],[000000]...
                        ]
        """
        return candidates
    
    def fault_i_attack(self, index: int, L16: list, R16: list) :

        candidates = [None]*8

        def worker(i, E_L16, E_L16i, P_1_delta):
            candidates[i] = self.SBox_attack(i, E_L16, E_L16i, P_1_delta)

        f_cipher_i = self.data.faulty_bin[index]


        f_cipher_i = self.operator.swap(
            self.operator.ip_permute(
                f_cipher_i
            )
        )

        L16i, R16i = f_cipher_i[:32], f_cipher_i[32:]

        

        Delta = [x ^ y for x, y in zip(R16, R16i)]

        P_1_delta = self.operator.p_inv_permute(Delta)

        E_L16 = self.operator.expand(L16)
        E_L16i = self.operator.expand(L16i)

        sbox_threads = []

        for i in range(8):
            t = threading.Thread(target=worker, args=(i, E_L16, E_L16i, P_1_delta))
            t.start()
            sbox_threads.append(t)

        for t in sbox_threads:
            t.join()


        """
        candidates = [ 8 lists, for every Sbox, each contain candidates
            [
                            [000000],[000000],[000000],[000000],[000000]...
            ],

            [
                            [000000],[000000],[000000],[000000],[000000]...
            ],
        ]
        """
        return candidates
    

    def get_k16(self):
        
        candidates = [None] * len(self.data.faulty)
        faulty_threads = []

        def f_worker(index: int, L16: list, R16: list):
            candidates[index] = self.fault_i_attack(index=index, L16=L16, R16=R16)

        cipher = self.data.cipher_bin

        cipher = self.operator.swap(
            self.operator.ip_permute(
                cipher
            )
        )

        L16, R16 = cipher[:32], cipher[32:]

        for faulty_index in range(len(self.data.faulty)) :
            t = threading.Thread(target=f_worker, args=(faulty_index, L16, R16))
            t.start()
            faulty_threads.append(t)

        for t in faulty_threads:
            t.join()


        # TODO: merge all candidates and filder doubled values
        """
        candidates = 
                        [ this level contain returned candidates for every faulty cipher
                            [ 8 lists, for every Sbox, each contain candidates
                                [
                                                [000000],[000000],[000000],[000000],[000000]...
                                ],

                                [
                                                [000000],[000000],[000000],[000000],[000000]...
                                ],
                            ]

                        ]

        """

        
        k16 = []

        for sbox_index in range(8):
            common = set(candidates[0][sbox_index])

            for fault_index in range(1, len(candidates)):
                common = common.intersection(set(candidates[fault_index][sbox_index]))

            k16.append(sorted(list(common)))

        return k16

    def get_key(self):
        C0_D0 = self.operator.PC2_inv(self.k16_bin)
        
        for i in range(2**8):
            candidate = C0_D0.copy()
            candidate_missings = [int(b) for b in f"{i:08b}"]
            j = 0

            for m in self.operator.get_PC2_missings():
                candidate[m] = candidate_missings[j]
                j += 1

            key = self.operator.PC1_inv(candidate)
            
            # Add parity bits at positions 7, 15, 23, 31, 39, 47, 55, 63
            
            for byte_idx in range(8):
                parity_pos = byte_idx * 8 + 7
                byte_bits = key[byte_idx*8 : byte_idx*8+7]
                parity = reduce(xor, byte_bits)
                key[parity_pos] = parity ^ 1

            ok, produced, key_hex = self.operator.check_des_key(key, self.data.plain, self.data.cipher)

            if ok:
                return key_hex
            
        return "00 00 00 00 00 00 00 00"

    def attack(self):

        candidates = self.get_k16()

        self.k16_bin = []

        for c in candidates:
            self.k16_bin += [int(b) for b in f"{c[0]:06b}"]
        
        self.k16_hex = self.operator.bits_to_bytes(self.k16_bin).hex(' ').upper()
      
        self.key = self.get_key()

        print(f"attack completed, recovered keys:\nK16 : {self.k16_hex}\nKey : {self.key}")



