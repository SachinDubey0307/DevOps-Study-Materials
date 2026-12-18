#Boolean Values
print(10>9)
print("ram" == "ram")
print("me" == "tp")

print("==========================================================")

a= 2
b= 33

if a>=b:
    print("a is greater than or equal to b")
else:
    print("b is greater than a")

print("==========================================================")

class hello:
    def __init__(self):
        print("hello world")
myobject= hello()
print(bool(hello))

print("===================  Functions can Return a Boolean =========================")

class myclass:
    def __len__(self):
        return True
myobj= myclass()
print(bool(myobj))


print("===================  Functions can Return a Boolean =========================")


def myfunc():
        return True
if myfunc():
    print("function returned True")
else:
    print("function returned False")

print("===================  Functions can Return a Boolean =========================")




      

