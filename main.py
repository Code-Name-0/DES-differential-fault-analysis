from fda_lib import DFA



def main():

    dfa = DFA(data_path="./data.json")

    dfa.attack()


if __name__ == "__main__":
    main()