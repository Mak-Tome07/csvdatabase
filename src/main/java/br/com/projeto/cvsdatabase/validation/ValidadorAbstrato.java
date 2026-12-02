package br.com.projeto.cvsdatabase.validation;

public abstract class ValidadorAbstrato<T>
        implements Validador<T> {

    protected void exigir(boolean condicao, String mensagem) {

        if (!condicao) {
            throw new IllegalArgumentException(mensagem);
        }
    }
}