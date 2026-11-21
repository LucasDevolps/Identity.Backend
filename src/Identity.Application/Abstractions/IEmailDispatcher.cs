namespace Identity.Application.Abstractions;

public interface IEmailDispatcher
{
    void Enqueue(EmailRequest request);
}
