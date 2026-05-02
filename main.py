from fda_lib import DFA, Data



def main():

    dfa = DFA(data_path="./data.json")

    # D = Data("./data.json")

    # print(D.cipher)
    # print(D.plain)

    dfa.attack()


if __name__ == "__main__":
    main()