using System;

public sealed class Ticket : IDisposable
{
    public int? Code { get; private set; }
    private bool _open = true;

    public Ticket(int? code)
    {
        Code = code;
    }

    public int Read()
    {
        if (!_open)
        {
            throw new ObjectDisposedException("Ticket");
        }
        if (Code == null)
        {
            throw new InvalidOperationException();
        }
        return Code.Value;
    }

    public void Dispose()
    {
        _open = false;
        Code = null;
    }
}
