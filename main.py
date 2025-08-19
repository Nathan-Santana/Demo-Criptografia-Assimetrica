from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
import os

chave_privada = None
chave_publica = None

def gerar_chaves():
    global chave_privada, chave_publica

    chave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    chave_publica = chave_privada.public_key()

    # Serializando as chaves em formato PEM
    privada_em_pem = chave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')

    publica_em_pem = chave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')

    print("\nChaves geradas com sucesso!")
    print("--- Chave Privada (PKCS8) ---")
    print(privada_em_pem)
    print("--- Chave Publica (SubjectPublicKeyInfo) ---")
    print(publica_em_pem)
    
def carregar_chave_publica():
    global chave_publica
    print("\nCole a chave publica em formato PEM abaixo (incluindo as linhas 'BEGIN' e 'END').")
    
    chave_publica_input = ""
    while True:
        line = input()
        chave_publica_input += line + "\n"
        if "-----END PUBLIC KEY-----" in line:
            break

    try:
        chave_publica = serialization.load_pem_public_key(chave_publica_input.encode('utf-8'))
        print("Chave pública carregada com sucesso")
    except Exception as e:
        print(f"\nErro ao carregar a chave publica. Certifique-se de que o formato PEM está correto. Erro: {e}")
        chave_publica = None
        
def criptografar_mensagem(mensagem: str) -> bytes:
    if not chave_publica:
        print('\nErro: Nenhuma chave publica disponivel. Gere ou carregue uma chave primeiro.')
        return None

    message_bytes = mensagem.encode('utf-8')
    mensagem_criptografada = chave_publica.encrypt(
        message_bytes,
        padding.PKCS1v15()
    )
    return mensagem_criptografada

def decriptografar_mensagem(mensagem_criptografada: bytes) -> str:
    if not chave_privada:
        print('\nErro: Nenhuma chave privada disponível. Gere as chaves primeiro.')
        return None
    try:
        mensagem_decriptografada = chave_privada.decrypt(
            mensagem_criptografada,
            padding.PKCS1v15()
        )
        return mensagem_decriptografada.decode('utf-8')
    except Exception as e:
        print(f'\nErro ao decriptografar a mensagem: {e}')
        return None

def main():
    global chave_privada, chave_publica

    while True:
        print('\n--- Menu ---')
        print('1. Gerar Novas Chaves')
        print('2. Carregar uma Chave Publica')
        print('3. Criptografar uma mensagem')
        print('4. Decriptografar uma mensagem')
        print('5. Sair')

        escolha = input('Escolha uma opção: ')

        if escolha == '1':
            gerar_chaves()
        elif escolha == '2':
            carregar_chave_publica()
        elif escolha == '3':
            if not chave_publica:
                print("\nPor favor, gere suas chaves (opcao 1) ou carregue uma chave publica (opcao 2) antes de criptografar.")
                continue
            mensagem_a_encriptar = input('Digite a mensagem que quer criptografar: ')
            dados_criptografados = criptografar_mensagem(mensagem_a_encriptar)
            if dados_criptografados:
                print(f'Mensagem criptografada em bytes: {dados_criptografados}')
        elif escolha == '4':
            try:
                if not chave_privada:
                    print('\nErro: Nenhuma chave privada disponivel para decriptar. Gere um novo par de chaves primeiro.')
                    continue
                dados_criptografados_str = input('Cole a mensagem criptografada (em bytes): ')
                dados_criptografados_bytes = eval(dados_criptografados_str)
                texto_decriptografado = decriptografar_mensagem(dados_criptografados_bytes)
                if texto_decriptografado:
                    print(f'Mensagem decriptada: {texto_decriptografado}')
            except Exception as e:
                print(f'Entrada invalida. A mensagem nao eh uma representacao de bytes valida. Erro: {e}')
        elif escolha == '5':
            print('Finalizando programa...')
            break
        else:
            print('Opcao invalida. Tente novamente.')

if __name__ == '__main__':
    main()